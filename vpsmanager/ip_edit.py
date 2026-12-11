"""Conservative persistent IP editing for static VPS interfaces.
Never guess provider addressing, overwrite an active SSH endpoint, or edit DHCP leases.
"""
import ipaddress, json, os, re, stat
from pathlib import Path
from dataclasses import dataclass
from .core import Error, active, confirm, run, supported, write
from .transaction import Transaction, finish


def ip(value, family):
    try: result=ipaddress.ip_interface(value)
    except ValueError: raise Error('Введите IP с маской, например 203.0.113.10/24 или 2001:db8::10/64.') from None
    if '/' not in value or result.version!=family or result.ip.is_unspecified or result.ip.is_multicast or result.ip.is_loopback or result.ip.is_link_local:
        raise Error('Введите обычный IPv'+str(family)+' с маской после косой черты (например /24 или /64). Служебные адреса не подходят.')
    if family==4 and result.network.prefixlen<31 and result.ip in (result.network.network_address,result.network.broadcast_address):
        raise Error('Это адрес сети или broadcast, не адрес узла.')
    return str(result)


def choose(title, items, label=str):
    if not items: raise Error('Нет подходящих вариантов.')
    print(title)
    for i,item in enumerate(items,1): print(f'{i}. {label(item)}')
    print('0. Назад')
    while True:
        v=input('Выбор: ').strip()
        if v=='0': return None
        if v.isascii() and v.isdigit() and len(v)<8 and 1<=int(v)<=len(items): return items[int(v)-1]
        print('Выберите номер из списка.')


def live(ready=False):
    result={}
    for iface in json.loads(run(['ip','-j','address','show']).stdout):
        name=iface.get('ifname','')
        if name=='lo' or not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}',name): continue
        result[name]=[str(ipaddress.ip_interface(f"{a['local']}/{a['prefixlen']}")) for a in iface.get('addr_info',[]) if a.get('scope')=='global' and (not ready or not any(a.get(k) for k in ('tentative','dadfailed')))]
    return result


def ssh_endpoint():
    # sudo may clear SSH_CONNECTION; walk parent environments instead of trusting its absence.
    pid=os.getpid(); visited=set()
    while pid>1 and pid not in visited:
        visited.add(pid)
        try:
            data=Path(f'/proc/{pid}/environ').read_bytes().split(b'\0')
            value=next((x.split(b'=',1)[1].decode() for x in data if x.startswith(b'SSH_CONNECTION=')),None)
            if value:
                fields=value.split()
                if len(fields)==4: return ipaddress.ip_address(fields[2].split('%')[0])
        except (OSError,ValueError,UnicodeError): pass
        try: pid=int(Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()[1])
        except (OSError,ValueError,IndexError): break
    return None


def guard_ssh(old):
    if not old: return
    if os.environ.get('TMUX') or os.environ.get('STY'):
        raise Error('Для смены/удаления IP выйдите из tmux/screen и откройте новое обычное SSH-подключение.')
    endpoint=ssh_endpoint()
    if endpoint==ipaddress.ip_interface(old).ip:
        raise Error('Вы подключены по удаляемому IP. Сначала добавьте новый IP (пункт 4), войдите по нему отдельной SSH-сессией и повторите замену/удаление. Или используйте консоль хостинга.')
    if endpoint is None:
        try: tty=os.ttyname(0)
        except OSError: tty=''
        if not re.fullmatch(r'/dev/(?:tty\d+|ttyS\d+|hvc\d+|console)',tty):
            raise Error('Не удалось установить адрес текущей SSH-сессии. Для удаления используйте обычное новое SSH-подключение без tmux/screen либо консоль хостинга.')
    # An IPv4-mapped IPv6 address may represent an IPv4 SSH endpoint.
    if getattr(endpoint,'ipv4_mapped',None)==ipaddress.ip_interface(old).ip:
        raise Error('Текущая SSH-сессия использует удаляемый IPv4.')


@dataclass
class Profile:
    manager: str
    paths: list
    addresses: list
    gateway: str
    persist: object
    apply: list
    undo: list
    # ifupdown uses explicit runtime operations instead of bouncing the interface.
    manual: bool=False


def safe_file(path):
    if not path.is_file() or path.is_symlink() or any(p.is_symlink() for p in path.parents): raise Error('Сетевой файл отсутствует или является ссылкой: '+str(path))
    return path


def nm_profile(iface,family,root=Path('/etc/NetworkManager/system-connections')):
    prop='ipv'+str(family)
    conn=run(['nmcli','-g','GENERAL.CON-UUID','device','show',iface]).stdout.strip()
    if not re.fullmatch(r'[0-9a-fA-F-]{36}',conn): raise Error('Активный профиль NetworkManager не найден.')
    def get(key): return run(['nmcli','--escape','no','-g',prop+'.'+key,'connection','show',conn]).stdout.strip()
    if get('method')!='manual': raise Error('Для этого семейства профиль не статический (DHCP/SLAAC). Его адреса автоматически не заменяются.')
    files=[p for p in root.glob('*') if p.is_file() and not p.is_symlink() and re.search(r'^uuid='+re.escape(conn)+r'\s*$',p.read_text(errors='replace'),re.M)]
    if len(files)!=1: raise Error('Не удалось однозначно определить постоянный файл NetworkManager.')
    safe_file(files[0]); addresses=[ip(x.strip(),family) for x in get('addresses').split(',') if x.strip()]
    gateway=get('gateway'); gateway='' if gateway=='--' else gateway
    def persist(values,gw):
        run(['nmcli','connection','modify',conn,prop+'.addresses',','.join(values),prop+'.gateway',gw])
    apply=[['nmcli','device','reapply',iface]]
    return Profile('NetworkManager',[str(root)],addresses,gateway,persist,apply,[['nmcli','connection','reload'],*apply])


def netplan_profile(iface,family,roots=None):
    try: import yaml
    except ImportError: raise Error('Для редактирования netplan нужен установленный python3-yaml.') from None
    matches=[]
    roots=roots or ('/lib/netplan','/etc/netplan','/run/netplan')
    for base in roots:
        for path in sorted(Path(base).glob('*.yaml')):
            try: doc=yaml.safe_load(path.read_text()) or {}
            except (OSError,yaml.YAMLError): raise Error('Не удалось безопасно прочитать netplan: '+str(path)) from None
            net=doc.get('network',{}); entries=net.get('ethernets',{})
            for ident,entry in entries.items():
                if ident==iface or entry.get('set-name')==iface:
                    matches.append((path,doc,entry))
                elif entry.get('match'):
                    raise Error('Обнаружен netplan с правилами match; автоматическое редактирование неоднозначно.')
    if len(matches)!=1: raise Error('Нужен один однозначный статический профиль Ethernet netplan (без объединения YAML).')
    path,doc,entry=matches[0]; safe_file(path)
    if path.parent!=Path(roots[1]): raise Error('Профиль netplan не находится в /etc/netplan.')
    if 'cloud-init' in path.name or 'cloud-init' in path.read_text().lower():
        raise Error('Сеть генерирует cloud-init. Сначала настройте постоянный адрес в панели провайдера или отключите генерацию сети cloud-init осознанно; файл не изменён.')
    if entry.get('dhcp'+str(family),False) or (family==6 and entry.get('accept-ra') is not False):
        raise Error('Для данного семейства включён DHCP или возможен SLAAC. Требуется явно статический профиль (для IPv6 accept-ra: false).')
    all_values=entry.get('addresses',[])
    if not isinstance(all_values,list) or any(not isinstance(x,str) for x in all_values): raise Error('Сложный список адресов netplan не поддерживается.')
    addresses=[ip(x,family) for x in all_values if ipaddress.ip_interface(x).version==family]
    other=[x for x in all_values if ipaddress.ip_interface(x).version!=family]
    key='gateway'+str(family); gateway=str(entry.get(key,'')); routes=entry.get('routes',[])
    defaults=[]
    for route in routes:
        if route.get('to') not in ('default','0.0.0.0/0','::/0') or not route.get('via'): continue
        if ipaddress.ip_address(str(route['via'])).version==family: defaults.append(route)
    if len(defaults)>1 or (defaults and gateway): raise Error('Несколько default-маршрутов: ручная проверка обязательна.')
    if defaults: gateway=str(defaults[0]['via'])
    if entry.get('routing-policy'): raise Error('Обнаружена policy routing: автоматическая замена небезопасна.')
    def persist(values,gw):
        entry['addresses']=other+values
        if gw!=gateway:
            if defaults: defaults[0]['via']=gw
            elif key in entry: entry[key]=gw
            elif gw: entry.setdefault('routes',[]).append({'to':'default','via':gw})
        write(path,yaml.safe_dump(doc,sort_keys=False,allow_unicode=True),0o600)
    apply=[['netplan','generate'],['netplan','apply']]
    return Profile('netplan',[str(path)],addresses,gateway,persist,apply,apply)


def networkd_profile(iface,family,roots=None):
    output=run(['networkctl','status',iface,'--no-pager'],env={**os.environ,'LC_ALL':'C'}).stdout
    match=re.search(r'Network File:\s+(\S+\.network)',output)
    if not match: raise Error('Не найден активный .network-файл.')
    path=safe_file(Path(match.group(1)))
    roots=roots or ('/etc/systemd/network','/run/systemd/network','/usr/lib/systemd/network','/lib/systemd/network')
    if path.parent!=Path(roots[0]): raise Error('Автоматическое изменение сгенерированного или системного .network-файла запрещено.')
    for base in roots:
        if list((Path(base)/(path.name+'.d')).glob('*.conf')): raise Error('Есть drop-in настройки networkd; автоматическое редактирование неоднозначно.')
    text=path.read_text(); mode=stat.S_IMODE(path.stat().st_mode)
    blocks=re.split(r'(?m)(?=^\s*\[[^\]\n]+\]\s*$)',text)
    candidates=[i for i,b in enumerate(blocks) if re.match(r'^\s*\[Network\]',b)]
    if len(candidates)!=1 or any(re.match(r'^\s*\[(?:Address|Route|RoutingPolicyRule)\]',b) for b in blocks): raise Error('Поддерживается простой статический [Network] без отдельных [Address]/[Route]/policy-секций.')
    idx=candidates[0]; block=blocks[idx]
    dhcp=re.findall(r'(?mi)^\s*DHCP\s*=\s*(\S+)',block)
    if any(v.lower() not in ('no','false','0', 'ipv6' if family==4 else 'ipv4') for v in dhcp): raise Error('Адрес выдаётся DHCP.')
    if family==6 and not re.search(r'(?mi)^\s*IPv6AcceptRA\s*=\s*(?:no|false|0)\s*$',block): raise Error('Для IPv6 требуется явное IPv6AcceptRA=no.')
    raw=re.findall(r'(?m)^\s*Address\s*=\s*([^\s#;]+)',block)
    addresses=[ip(x,family) for x in raw if ipaddress.ip_interface(x).version==family]
    gws=[x for x in re.findall(r'(?m)^\s*Gateway\s*=\s*([^\s#;]+)',block) if ipaddress.ip_address(x).version==family]
    if len(gws)>1: raise Error('Несколько шлюзов networkd.')
    gateway=gws[0] if gws else ''
    def persist(values,gw):
        lines=block.splitlines(); out=[]
        for line in lines:
            m=re.match(r'^\s*(Address|Gateway)\s*=\s*([^\s#;]+)',line)
            if m and (ipaddress.ip_interface(m[2]).version if m[1]=='Address' else ipaddress.ip_address(m[2]).version)==family: continue
            out.append(line)
        out.extend('Address='+v for v in values)
        if gw: out.append('Gateway='+gw)
        blocks[idx]='\n'.join(out)+'\n'; write(path,''.join(blocks),mode)
    apply=[['networkctl','reload'],['networkctl','reconfigure',iface]]
    return Profile('systemd-networkd',[str(path)],addresses,gateway,persist,apply,apply)


def ifupdown_profile(iface,family,root=Path('/etc/network')):
    # Support the common static Debian stanza; secondary addresses use owned hooks.
    main=safe_file(root/'interfaces'); text=main.read_text()
    paths=[main]
    if re.search(r'(?m)^\s*source\s+/etc/network/interfaces\.d/\*\s*$',text): paths+=sorted((root/'interfaces.d').glob('*'))
    elif re.search(r'(?m)^\s*source-directory\s+/etc/network/interfaces\.d\s*$',text): paths+=[x for x in sorted((root/'interfaces.d').glob('*')) if re.fullmatch(r'[A-Za-z0-9_-]+',x.name)]
    if any(not re.fullmatch(r'\s*(?:source\s+/etc/network/interfaces\.d/\*|source-directory\s+/etc/network/interfaces\.d)\s*',line) for line in text.splitlines() if re.match(r'^\s*source(?:-directory)?\s+',line)): raise Error('Нестандартные include ifupdown; автоматическое редактирование запрещено.')
    af='inet' if family==4 else 'inet6'; matches=[]
    for path in paths:
        if not path.is_file(): continue
        text=path.read_text(); lines=text.splitlines(keepends=True)
        for i,line in enumerate(lines):
            m=re.match(r'^\s*iface\s+(\S+)\s+(\S+)\s+(\S+)',line)
            if not m or m[1]!=iface or m[2]!=af: continue
            if m[3]!='static': raise Error('ifupdown использует DHCP/auto, нужен статический профиль.')
            end=i+1
            while end<len(lines) and not re.match(r'^\s*(?:iface|auto|allow-\S+|mapping|source(?:-directory)?)\s+',lines[end]): end+=1
            matches.append((path,lines,i,end))
    if len(matches)!=1: raise Error('Нужна одна статическая секция iface '+iface+' '+af+'.')
    path,lines,start,end=matches[0]; safe_file(path); mode=stat.S_IMODE(path.stat().st_mode)
    if 'cloud-init' in path.name or 'cloud-init' in ''.join(lines).lower(): raise Error('Файл управляется cloud-init. Измените постоянную конфигурацию у провайдера.')
    stanza=lines[start+1:end]; options={}; extra=[]
    for line in stanza:
        s=line.strip()
        if not s or s.startswith('#'): continue
        m=re.fullmatch(r'post-up ip -[46] addr replace (\S+) dev '+re.escape(iface)+r' # vps-manager',s)
        if m: extra.append(ip(m[1],family)); continue
        if re.fullmatch(r'pre-down ip -[46] addr del \S+ dev '+re.escape(iface)+r' \|\| true # vps-manager',s): continue
        k,_,v=s.partition(' ')
        if not v: k,_,v=s.partition('\t')
        if k not in ('address','netmask','gateway','dns-nameservers','dns-search','metric','mtu') or k in options: raise Error('Сложная секция ifupdown: неподдерживаемая настройка '+k)
        options[k]=v.strip()
    if 'address' not in options: raise Error('В ifupdown отсутствует address.')
    primary=options['address']; mask=options.get('netmask')
    if '/' not in primary:
        if not mask: raise Error('Нет маски в ifupdown.')
        primary+='/'+mask
    addresses=[ip(primary,family),*extra]; gateway=options.get('gateway','')
    def persist(values,gw):
        if not values: raise Error('Нельзя удалить последний адрес статического профиля.')
        retained=[l for l in stanza if not re.match(r'^\s*(?:address|netmask|gateway)\s+',l) and not l.rstrip().endswith('# vps-manager')]
        body=['    address '+values[0]+'\n']
        if gw: body.append('    gateway '+gw+'\n')
        for v in values[1:]:
            body.extend([f'    post-up ip -{family} addr replace {v} dev {iface} # vps-manager\n',f'    pre-down ip -{family} addr del {v} dev {iface} || true # vps-manager\n'])
        write(path,''.join(lines[:start+1]+body+retained+lines[end:]),mode)
    return Profile('ifupdown',[str(path)],addresses,gateway,persist,[],[],True)


def profile(iface,family):
    # A netplan interface is defined by YAML even when its renderer is NM/networkd.
    if any(Path('/etc/netplan').glob('*.yaml')): return netplan_profile(iface,family)
    if active('NetworkManager'):
        status=run(['nmcli','-g','GENERAL.STATE','device','show',iface],check=False)
        if status.returncode==0 and status.stdout.strip().startswith('100'): return nm_profile(iface,family)
    if active('systemd-networkd'):
        status=run(['networkctl','status',iface,'--no-pager'],check=False,env={**os.environ,'LC_ALL':'C'})
        if status.returncode==0 and re.search(r'Network File:\s+\S+\.network',status.stdout): return networkd_profile(iface,family)
    return ifupdown_profile(iface,family)


def planned(values,old,new):
    result=list(values)
    if old:
        if old not in result: raise Error('Адрес не найден в постоянной статической конфигурации.')
        pos=result.index(old); result.remove(old)
        if new:
            if new in result: result.remove(new)
            result.insert(pos,new)
    elif new:
        if any(ipaddress.ip_interface(v).ip==ipaddress.ip_interface(new).ip for v in result): raise Error('Такой IP уже есть в профиле.')
        result.append(new)
    if not result: raise Error('Нельзя удалить последний статический адрес. Используйте замену.')
    return result


def check_gateway(value,family):
    try: gw=ipaddress.ip_address(value)
    except ValueError: raise Error('Некорректный шлюз.') from None
    if gw.version!=family or gw.is_multicast or gw.is_unspecified or gw.is_loopback or getattr(gw,'scope_id',None): raise Error('Некорректный шлюз для данного семейства.')
    return str(gw)


def edit(operation,family=None):
    supported()
    if operation not in ('replace','add','delete'): raise Error('Неизвестная операция с IP.')
    print('\n'+{'replace':'Замена IP: новый адрес займёт место старого.','add':'Добавление IP: старый адрес и шлюз останутся.','delete':'Удаление IP: сервер перестанет принимать подключения по этому адресу.'}[operation])
    print('Используйте только адрес и маску, выданные вашим хостингом. Не выбирайте их наугад.')
    if family is None:
        family=choose('Как выглядит ваш IP?',[4,6],lambda v:'IPv4 (например 203.0.113.10)' if v==4 else 'IPv6 (например 2001:db8::10)')
        if family is None: return
    current=live(); interfaces=list(current)
    iface=choose('Выберите сетевое подключение (ориентируйтесь на текущий IP):',interfaces,lambda n:n+' — '+(', '.join(current[n]) or 'без глобальных адресов'))
    if iface is None: return
    p=profile(iface,family)
    print('Шлюз (адрес выхода из сети):',p.gateway or 'нет')
    print('Способ хранения настроек (для справки):',p.manager)
    print('IP-адреса, сохранённые в настройках:',', '.join(p.addresses) or 'нет')
    old=new=None
    if operation in ('replace','delete'):
        old=choose('Какой IP '+('заменить' if operation=='replace' else 'удалить')+'?',[v for v in p.addresses if v in current[iface]])
        if old is None: return
        guard_ssh(old)
    if operation in ('replace','add'):
        print('Введите IP и маску через /, как указано в панели хостинга.')
        print('Пример формата: '+('203.0.113.10/24 (или 203.0.113.10/255.255.255.0)' if family==4 else '2001:db8::10/64')+'. Это только пример, не используйте его как свой адрес.')
        existing=[v for v in p.addresses if v!=old and v in current[iface]]
        if operation=='replace' and existing:
            raw=choose('Новый IP:',existing+['Ввести новый адрес вручную'])
            if raw is None: return
            if raw=='Ввести новый адрес вручную': raw=input('Новый IP с маской от хостинга (0 — назад): ').strip()
        else: raw=input('Новый IP с маской от хостинга (0 — назад): ').strip()
        if raw=='0': return
        new=ip(raw,family)
        if new==old: raise Error('Новый адрес совпадает со старым.')
        if old and ipaddress.ip_interface(new).ip==ipaddress.ip_interface(old).ip: raise Error('Изменение только маски этим мастером не поддерживается.')
        for name,values in current.items():
            for value in values:
                if ipaddress.ip_interface(value).ip==ipaddress.ip_interface(new).ip and not (operation=='replace' and name==iface and value==new and value in p.addresses):
                    raise Error('IP уже используется; выберите другой или замените старый на ранее добавленный постоянный IP.')
        confirm('Адрес выделен вашему VPS провайдером')
    values=planned(p.addresses,old,new); gw=p.gateway
    if operation=='replace':
        print('Шлюз — адрес, через который сервер выходит в интернет. Меняйте его только по инструкции хостинга.')
        raw=input('Новый шлюз (Enter — оставить текущий, 0 — назад): ').strip()
        if raw=='0': return
        if raw: gw=check_gateway(raw,family)
    # Refuse replacing an address which is missing from runtime/config, and complex policy routing.
    live_family={v for v in current[iface] if ipaddress.ip_interface(v).version==family}
    if live_family!=set(p.addresses): raise Error('Постоянные и активные адреса не совпадают. Сначала устраните расхождение.')
    if old:
        rules=json.loads(run(['ip','-j','-'+str(family),'rule','show']).stdout)
        if any(r.get('priority') not in (0,32766,32767) for r in rules): raise Error('Обнаружены дополнительные правила маршрутизации. Замена/удаление требует ручной проверки.')
        routes_all=json.loads(run(['ip','-j','-'+str(family),'route','show','table','main']).stdout)
        if any(r.get('prefsrc')==str(ipaddress.ip_interface(old).ip) and r.get('protocol')!='kernel' for r in routes_all): raise Error('Есть некернельный маршрут с привязкой к старому IP. Нужна ручная проверка.')
    fam='-'+str(family); routes=json.loads(run(['ip','-j',fam,'route','show','default']).stdout)
    defaults=[r for r in routes if r.get('dev')==iface]
    if old and len(defaults)>1: raise Error('Несколько маршрутов по умолчанию на интерфейсе; требуется ручная проверка.')
    if old and any(r.get('prefsrc')==str(ipaddress.ip_interface(old).ip) for r in defaults): raise Error('Маршрут явно привязан к удаляемому IP. Сначала измените этот маршрут вручную.')
    if gw!=p.gateway:
        if len(defaults)!=1 or defaults[0].get('gateway')!=p.gateway or len(routes)!=1: raise Error('Изменение шлюза разрешено только для одного обычного default-маршрута.')
        if not any(ipaddress.ip_address(gw) in ipaddress.ip_interface(v).network for v in values) and not ipaddress.ip_address(gw).is_link_local: raise Error('Новый шлюз вне подсети. Для on-link/ /32 используйте расширенный мастер или настройки провайдера.')
    if old and p.manual and old==p.addresses[0] and p.gateway and not any(ipaddress.ip_address(gw) in ipaddress.ip_interface(v).network for v in values) and not ipaddress.ip_address(gw).is_link_local:
        raise Error('Шлюз вне подсети после изменения. Нужна ручная on-link настройка.')
    if operation=='delete' and old==p.addresses[0] and p.gateway and not any(ipaddress.ip_address(p.gateway) in ipaddress.ip_interface(v).network for v in values) and not ipaddress.ip_address(p.gateway).is_link_local:
        raise Error('Удаление может оставить шлюз недоступным. Используйте замену с корректным шлюзом.')
    print('\nПроверьте перед сохранением. При отсутствии подтверждения за 5 минут настройки будут отменены автоматически.')
    print('Будет изменено:',iface,'IPv'+str(family),'\n ',', '.join(p.addresses),'→',', '.join(values),'\n Шлюз:',p.gateway or 'нет','→',gw or 'нет')
    print('Файлы:',', '.join(p.paths)); print('Настройки DNS, Xray, 3x-ui и сертификаты автоматически не изменяются.')
    confirm('Создать резервную копию и применить с автоматическим откатом через 5 минут')
    addr_cmd=lambda action,v:['ip',fam,'addr',action,v,'dev',iface]
    added=new and new not in current[iface]
    undo=[]; route_new=route_old=None; promote=None
    if p.manual:
        if old and family==4:
            # /proc path avoids ambiguity for interface names containing dots.
            proc=Path('/proc/sys/net/ipv4/conf')/iface/'promote_secondaries'
            original=proc.read_text().strip()
            if original not in ('0','1'): raise Error('Не удалось определить promote_secondaries.')
            promote=(proc,original)
            # sysctl slash notation treats dots in interface name literally.
            key='net/ipv4/conf/'+iface+'/promote_secondaries'
            undo.append({'args':['sysctl','-w',key+'=1']})
        if old: undo.append({'args':addr_cmd('replace',old)})
        if old and defaults and p.gateway:
            if defaults[0].get('gateway')!=p.gateway or any(k in defaults[0] for k in ('multipath','nexthops','encap','prefsrc')): raise Error('Сложный default-маршрут ifupdown; автоматическое изменение запрещено.')
            def route_cmd(g):
                r=['ip',fam,'route','replace','default','via',g,'dev',iface]
                if 'metric' in defaults[0]: r+=['metric',str(defaults[0]['metric'])]
                return r
            route_new=route_cmd(gw); route_old=route_cmd(p.gateway); undo.append({'args':route_old})
        if added: undo.append({'args':addr_cmd('del',new),'required':False})
        if promote: undo.append({'args':['sysctl','-w',key+'='+original]})
    else:
        undo=[{'args':c} for c in p.undo]
    tx=Transaction('IP '+operation+' '+iface+' IPv'+str(family),p.paths,undo,300)
    try:
        tx.arm()
        p.persist(values,gw)
        if p.manual:
            if promote: run(['sysctl','-w',key+'=1'])
            if added: run(addr_cmd('add',new))
            if route_new and gw!=p.gateway: run(route_new)
            if old: run(addr_cmd('del',old))
            if route_new: run(route_new)
            if promote: run(['sysctl','-w',key+'='+original])
        else:
            for command in p.apply: run(command,timeout=60)
        # Allow IPv6 DAD and asynchronous managers to settle, without touching unrelated addresses.
        import time
        for _ in range(10):
            now=live(ready=True).get(iface,[])
            if all(v in now for v in values) and (not old or old not in now): break
            time.sleep(1)
        else: raise Error('Активные адреса не совпадают с ожидаемыми; откат.')
        if gw:
            actual=json.loads(run(['ip','-j',fam,'route','show','default']).stdout)
            if not any(r.get('gateway')==gw and r.get('dev')==iface for r in actual): raise Error('Ожидаемый шлюз не активен.')
        if old and defaults:
            source=str(ipaddress.ip_interface(new or values[0]).ip)
            if operation=='replace' and old==p.addresses[0] and len(routes)==1:
                destination='1.1.1.1' if family==4 else '2606:4700:4700::1111'
                selected=json.loads(run(['ip','-j',fam,'route','get',destination]).stdout)
                if not selected or selected[0].get('dev')!=iface or selected[0].get('prefsrc',selected[0].get('src'))!=source: raise Error('Новый основной IP не выбран исходящим маршрутом. Изменения отменяются.')
            run(['curl',fam,'--noproxy','*','--interface',source,'--fail','--silent','--show-error','--max-time','15','https://www.cloudflare.com/cdn-cgi/trace'],timeout=20)
        if operation=='add' and defaults:
            try:
                check=run(['curl',fam,'--noproxy','*','--interface',str(ipaddress.ip_interface(new).ip),'--fail','--silent','--show-error','--max-time','10','https://www.cloudflare.com/cdn-cgi/trace'],check=False,timeout=12)
                print('Исходящий HTTPS с нового IP:', 'работает' if check.returncode==0 else 'не проверен; уточните маршрутизацию у провайдера.')
            except Error: print('Исходящий HTTPS с нового IP не проверен.')
        if new: print('Не закрывайте это окно. Откройте второе SSH-окно и попробуйте войти на новый IP, если он предназначен для SSH. Вернитесь сюда и подтвердите только после успешной проверки. Если вход не работает — отмените. Программа не может проверить вход извне сама.')
        finish(tx,'Проверки выполнены. Подтвердить постоянные изменения')
        print('Изменения сохранены. Проверьте DNS, привязки служб и клиентские VPN-ссылки.')
    except BaseException:
        tx.rollback(); raise
