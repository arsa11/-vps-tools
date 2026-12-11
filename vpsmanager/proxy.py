"""Reality provisioning and panel-persisted cascade routing."""
import copy, getpass, json, secrets, socket, subprocess, tempfile, time, uuid
from pathlib import Path
from urllib.parse import urlencode
from .core import Error, STATE, confirm, free_port, hostname, os, port, private_dir, read, redact, run, supported, write
from .panel import connect
from .xui import validate_config, xray_binary, PANEL_PATHS, undo_panel, panel_health
from .transaction import Transaction, finish
from routing import parse_vless

def build_reality(number,sni,target_port,private,public,ident,sid,email):
    client={'id':ident,'flow':'xtls-rprx-vision','email':email,'enable':True,'limitIp':0,'totalGB':0,'expiryTime':0,'subId':secrets.token_hex(8),'reset':0}
    stream={'network':'tcp','security':'reality','realitySettings':{'show':False,'dest':f'{sni}:{target_port}','xver':0,'serverNames':[sni],'privateKey':private,'shortIds':[sid],'settings':{'publicKey':public,'fingerprint':'chrome','serverName':sni,'spiderX':'/'}}}
    payload={'remark':'VPS Manager Reality','enable':True,'listen':'','port':number,'protocol':'vless','settings':json.dumps({'clients':[client],'decryption':'none','fallbacks':[]}), 'streamSettings':json.dumps(stream),'sniffing':json.dumps({'enabled':True,'destOverride':['http','tls','quic'],'routeOnly':True}),'allocate':json.dumps({'strategy':'always','refresh':5,'concurrency':3})}
    probe={'inbounds':[{'listen':'127.0.0.1','port':number,'protocol':'vless','settings':{'clients':[{'id':ident,'flow':'xtls-rprx-vision'}],'decryption':'none'},'streamSettings':stream}],'outbounds':[{'protocol':'freedom'}]}
    return payload,probe

def reality():
    supported(); panel=connect(); inbounds=panel.inbounds()
    print('1. Создать новый Reality inbound\n2. Изменить существующий Reality inbound\n0. Назад')
    choice=input('Выбор: ').strip()
    if choice=='0': return
    if choice=='2': return edit_reality(panel,inbounds)
    if choice!='1': raise Error('Выберите 0, 1 или 2.')
    number=port(input('Порт Reality [443]: ') or 443)
    if any(int(i['port'])==number for i in inbounds): raise Error('Inbound с этим портом уже существует.')
    free_port(number); sni=hostname(input('SNI/target домен с TLS 1.3: ').strip()); target_port=port(input('Порт target [443]: ') or 443)
    run(['openssl','s_client','-connect',f'{sni}:{target_port}','-servername',sni,'-tls1_3','-brief'],input='',timeout=15)
    keys=run([xray_binary(),'x25519']).stdout
    values={line.split(':',1)[0].strip().lower():line.split(':',1)[1].strip() for line in keys.splitlines() if ':' in line}
    private=values.get('private key') or values.get('privatekey'); public=values.get('public key') or values.get('password') or values.get('password (publickey)') or values.get('publickey')
    if not private or not public: raise Error('Не удалось разобрать ключи Xray; несовместимая версия.')
    ident=str(uuid.uuid4()); sid=secrets.token_hex(8); email='vps-manager-'+secrets.token_hex(4)
    payload,probe=build_reality(number,sni,target_port,private,public,ident,sid,email)
    validate_config(probe)
    host=hostname(input('Адрес этого VPS для клиентской ссылки: ').strip()); authority='['+host+']' if ':' in host else host
    uri=f'vless://{ident}@{authority}:{number}?'+urlencode({'encryption':'none','security':'reality','sni':sni,'fp':'chrome','pbk':public,'sid':sid,'type':'tcp','flow':'xtls-rprx-vision'})+'#VPS-Manager'
    confirm('Создать Reality inbound на порту '+str(number))
    tx=Transaction('Reality inbound',PANEL_PATHS,undo_panel(),300).arm()
    try:
        panel.request('panel/api/inbounds/add',payload); panel.restart_xray(); time.sleep(3); panel_health()
        after=panel.inbounds()
        if not any(i.get('port')==number and i.get('enable') for i in after): raise Error('Inbound не появился.')
        private_dir(STATE/'clients'); output=STATE/'clients'/f'reality-{number}.txt'; write(output,uri+'\n')
        print('VLESS URI сохранён в',output,'(0600).')
        if input('Показать URI в терминале? [да/НЕТ]: ').strip().lower() in ('да','д','yes','y'): print(uri)
        if input('Показать QR (нужен qrencode)? [да/НЕТ]: ').strip().lower() in ('да','д','yes','y'):
            try: print(run(['qrencode','-t','ANSIUTF8'],input=uri).stdout)
            except Error: print('QR недоступен: установите qrencode. Клиентская ссылка уже сохранена.')
        finish(tx,'Подключение клиентом проверено и inbound нужно сохранить')
    except BaseException: tx.rollback(); raise

def panel_json(value):
    if isinstance(value,str): value=json.loads(value)
    if not isinstance(value,dict): raise Error('Панель вернула некорректные настройки inbound.')
    return copy.deepcopy(value)

def reality_payload(entry,number,remark,sni,target):
    payload={key:copy.deepcopy(entry[key]) for key in ('up','down','total','remark','enable','expiryTime','listen','port','protocol','settings','streamSettings','sniffing','allocate') if key in entry}
    for key in ('settings','streamSettings','sniffing','allocate'):
        if key in payload and isinstance(payload[key],dict): payload[key]=json.dumps(payload[key])
    stream=panel_json(payload['streamSettings'])
    if payload['protocol']!='vless' or stream.get('security')!='reality': raise Error('Выбранный inbound не VLESS Reality.')
    payload.update(port=port(number),remark=remark)
    reality=stream['realitySettings']
    reality['serverNames']=[hostname(sni)]
    if 'serverName' in reality.get('settings',{}): reality['settings']['serverName']=hostname(sni)
    reality['target' if 'target' in reality else 'dest']=target
    payload['streamSettings']=json.dumps(stream)
    return payload

def edit_reality(panel,entries):
    candidates=[i for i in entries if i.get('protocol')=='vless' and panel_json(i['streamSettings']).get('security')=='reality']
    if not candidates: raise Error('Существующих VLESS Reality inbound нет.')
    for i in candidates: print('ID:',i['id'],'порт:',i['port'],'название:',i.get('remark',''))
    selected=input('ID inbound (Enter — назад): ').strip()
    if not selected: return
    old=next((i for i in candidates if str(i['id'])==selected),None)
    if old is None: raise Error('Неизвестный ID.')
    from .inbound_editor import edit, payload as encode_payload, draft, unsaved_fields
    value=edit(old)
    if value is None: return
    number=port(value['port']); remark=value.get('remark','')
    if number!=int(old['port']):
        if any(int(i['port'])==number for i in entries): raise Error('Порт занят другим inbound.')
        free_port(number)
    listen=value.get('listen') or '0.0.0.0'
    try:
        with socket.socket(socket.AF_INET6 if ':' in listen else socket.AF_INET) as check: check.bind((listen,0))
    except OSError: raise Error('Listen должен быть адресом, назначенным этому VPS.') from None
    payload=encode_payload(value)
    probe={'inbounds':[{'listen':'127.0.0.1','port':number,'protocol':'vless','settings':value['settings'],'streamSettings':value['streamSettings'],'sniffing':value.get('sniffing',{})}],'outbounds':[{'protocol':'freedom'}]}
    validate_config(probe)
    print('Изменение UUID, ключей, SNI, порта и транспорта требует обновления клиентов.')
    confirm('Изменить выбранный inbound '+selected)
    tx=Transaction('Edit Reality inbound',PANEL_PATHS,undo_panel(),300).arm()
    try:
        current=next((i for i in panel.inbounds() if str(i['id'])==selected),None)
        fields=('remark','enable','expiryTime','listen','port','protocol','settings','streamSettings','sniffing','allocate')
        if current is None or draft(current)!=draft(old): raise Error('Inbound изменён другим пользователем. Повторите операцию.')
        for key in ('up','down'):
            if key in current: payload[key]=current[key]
        panel.request('panel/api/inbounds/update/'+selected,payload)
        panel.restart_xray(); time.sleep(3); panel_health()
        after=next((i for i in panel.inbounds() if str(i['id'])==selected),None)
        if after is None: raise Error('Inbound отсутствует после сохранения.')
        missing=unsaved_fields(draft(old),value,draft(after))
        if missing: raise Error('Панель не сохранила изменённые поля: '+', '.join(missing[:12])+'. Выполняется откат.')
        if value.get('enable',True):
            listeners=run(['ss','-H','-lntup']).stdout.splitlines()
            if not any('xray' in line.lower() and any(field.endswith(':'+str(number)) for field in line.split()) for line in listeners): raise Error('Xray не открыл порт inbound. Выполняется откат.')
        finish(tx,'Проверьте подключение клиентом. Сохранить настройки')
    except BaseException: tx.rollback(); raise

def outbound_probe(outbound,url='https://www.cloudflare.com/cdn-cgi/trace'):
    # Real VLESS handshake through an isolated local Xray client, not merely TCP connect.
    with socket.socket() as sock: sock.bind(('127.0.0.1',0)); local=sock.getsockname()[1]
    config={'log':{'loglevel':'none'},'inbounds':[{'listen':'127.0.0.1','port':local,'protocol':'socks','settings':{'auth':'noauth','udp':False}}],'outbounds':[outbound]}
    validate_config(config); private_dir(STATE/'tmp')
    with tempfile.TemporaryDirectory(dir=STATE/'tmp') as d:
        path=Path(d)/'probe.json'; write(path,config)
        env=os.environ.copy(); env['XRAY_LOCATION_ASSET']='/usr/local/x-ui/bin'
        process=subprocess.Popen([str(xray_binary()),'run','-config',str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=env)
        try:
            time.sleep(1)
            if process.poll() is not None: raise Error('Тестовый Xray не запустился.')
            result=run(['curl','--fail','--silent','--show-error','--max-time','20','--socks5-hostname',f'127.0.0.1:{local}',url],timeout=25)
            return result.stdout
        finally:
            process.terminate()
            try: process.wait(timeout=5)
            except subprocess.TimeoutExpired: process.kill(); process.wait()

def build_cascade(config,outbound,tags,mode='ru-direct-eu',exceptions=None,priority='first'):
    if mode not in ('ru-direct-eu','all-eu','custom') or not tags: raise Error('Нужны шаблон и inbound.')
    result=copy.deepcopy(config)
    out=result.setdefault('outbounds',[])
    # Only replace an explicitly named manager-owned pair; preserve every other outbound.
    managed={'vps-manager-eu','vps-manager-direct'}
    out[:]=[o for o in out if o.get('tag') not in managed]
    outbound=copy.deepcopy(outbound); outbound['tag']='vps-manager-eu'; out.extend([outbound,{'tag':'vps-manager-direct','protocol':'freedom'}])
    routing=result.setdefault('routing',{}); rules=routing.setdefault('rules',[])
    rules[:]=[r for r in rules if not str(r.get('ruleTag','')).startswith('vps-manager-')]
    new=[]
    def rule(kind,values):
        new.append({'type':'field','ruleTag':'vps-manager-'+kind,'inboundTag':tags,kind:values,'outboundTag':'vps-manager-direct'})
    if mode=='ru-direct-eu': rule('domain',['domain:ru','domain:su','domain:xn--p1ai']); rule('ip',['geoip:ru'])
    for kind,values in (exceptions or {}).items():
        if kind not in ('domain','ip') or not isinstance(values,list) or not all(isinstance(v,str) and v for v in values): raise Error('Исключения: domain/ip → список строк.')
        rule(kind,values)
    new.append({'type':'field','ruleTag':'vps-manager-default','inboundTag':tags,'outboundTag':'vps-manager-eu'})
    routing['domainStrategy']='IPIfNonMatch'
    routing['rules']=new+rules if priority=='first' else rules+new
    return result

def select_cascade_inbounds(entries):
    if not entries:
        print('В панели нет inbound. Сначала создайте подключение в разделе VPN или в 3x-ui.')
        return []
    choices=[entry for entry in entries if entry.get('enable',True) and isinstance(entry.get('tag'),str) and entry['tag'].strip()]
    if not choices:
        print('Нет включённых inbound с тегами. Проверьте подключения в 3x-ui; каскад не изменён.')
        return []
    for index,entry in enumerate(choices,1):
        print(str(index)+'. '+str(entry.get('remark') or 'Без названия')+' | порт '+str(entry.get('port'))+' | '+str(entry.get('protocol'))+' | тег '+entry['tag'])
    while True:
        answer=input('Номера подключений через запятую; все (или all) — все; 0/Enter — назад: ').strip().lower()
        if answer in ('','0'): return []
        if answer in ('all','все'): return list(dict.fromkeys(entry['tag'] for entry in choices))
        try: indices=[int(item.strip())-1 for item in answer.split(',')]
        except ValueError:
            print('Введите номера из списка, например 1 или 1,2.'); continue
        if any(index<0 or index>=len(choices) for index in indices):
            print('Такого номера в списке нет.'); continue
        return list(dict.fromkeys(choices[index]['tag'] for index in indices))

def routing():
    supported(); panel=connect(); entries=panel.inbounds()
    tags=select_cascade_inbounds(entries)
    if not tags: return
    outbound=parse_vless(getpass.getpass('Полная EU VLESS-ссылка (ввод скрыт): '))
    print('Проверка реального VLESS-подключения RU → EU…')
    try: print(redact(outbound_probe(outbound)))
    except Error:
        confirm('EU не прошёл тест подключения. Применить несмотря на недоступность EU')
    print('Куда направлять трафик выбранных подключений?\n1. Россия напрямую, остальное через EU (по умолчанию)\n2. Весь трафик через EU\n3. Свои исключения из JSON\n0. Отмена')
    mode=input('Выбор [1]: ').strip() or '1'
    if mode=='0': return
    mode={'1':'ru-direct-eu','2':'all-eu','3':'custom'}.get(mode,mode)
    if mode not in ('ru-direct-eu','all-eu','custom'): raise Error('Выберите 1, 2 или 3.')
    exceptions={}
    if mode=='custom': exceptions=read(input('JSON-файл исключений {"domain": [...], "ip": [...]}: ').strip())
    old=panel.template(); print('Существующих правил:',len(old.get('routing',{}).get('rules',[])))
    print('Порядок правил:\n1. После существующих правил (по умолчанию)\n2. Перед существующими правилами (может изменить их действие)\n0. Отмена')
    priority=input('Выбор [1]: ').strip() or '1'
    if priority=='0': return
    priority={'1':'last','2':'first'}.get(priority,priority)
    if priority not in ('first','last'): raise Error('Неверный приоритет.')
    if priority=='first': confirm('Каскад получит приоритет перед существующими блокирующими и другими правилами выбранных inbound')
    new=build_cascade(old,outbound,tags,mode,exceptions,priority)
    # Test using the panel template plus real inbound definitions for route tag validation.
    validate_config(new)
    print('Системные маршруты не изменяются. DNS strategy: IPIfNonMatch. Для RU нужны geoip.dat с RU; домены .ru/.su/.рф идут напрямую, остальные классифицируются по IP.')
    if priority=='last': print('Старые широкие правила могут перехватить трафик раньше каскада; проверьте порядок в панели.')
    confirm('Сохранить каскад через API шаблона 3x-ui')
    tx=Transaction('cascade',PANEL_PATHS,undo_panel(),300).arm()
    try:
        if panel.template()!=old: raise Error('Шаблон изменён другим пользователем. Повторите операцию с актуальным состоянием.')
        panel.save_template(new); panel.restart_xray(); time.sleep(3); panel_health()
        if panel.template().get('routing')!=new['routing']: raise Error('Панель не сохранила правила.')
        finish(tx,'Проверьте RU и зарубежный домен через подключённый клиент. Маршруты работают')
    except BaseException: tx.rollback(); raise
