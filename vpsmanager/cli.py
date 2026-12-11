"""Interactive Russian CLI and automation-friendly read-only commands."""
import argparse, json, os, sys
from pathlib import Path
from .core import Error, STATE, active, display_version, confirm, lock, private_dir, read, redact, root, run, supported, write
from . import backup, system, network, xui, proxy, certificates, security, updates, dashboard, ip_edit
from .transaction import Transaction, finish, rollback

def select(title,choices,header=None,back="Назад",refresh=False,intro=None):
    while True:
        print('\n'+title)
        if header: header()
        if intro: print(intro)
        for index,(label,_) in enumerate(choices,1): print(str(index)+'. '+label)
        if refresh: print('Enter. Обновить состояние')
        print('0. '+back)
        answer=input('Выберите пункт: ').strip()
        if answer=='0': return
        if refresh and not answer: continue
        if not answer.isascii() or not answer.isdigit() or len(answer)>8 or not 1<=int(answer)<=len(choices): print(f'Такого пункта нет. Введите число от 0 до {len(choices)}.'); continue
        try: choices[int(answer)-1][1]()
        except (Error,OSError,ValueError,KeyError) as e:
            if str(e)=='Операция отменена.': print('Операция отменена. Возвращаемся в меню.')
            else: print('Не удалось выполнить действие:',redact(str(e)))
        except KeyboardInterrupt: print('\nОперация прервана; проверьте список транзакций, если был запущен откат.')

def report():
    online=input('Проверить также интернет и внешние DNS? [да/НЕТ]: ').strip().lower() in ('да','д','y','yes')
    result=system.diagnostics(online)
    dashboard.print_diagnostics(result)
    if input('Показать полный технический отчёт? [да/НЕТ]: ').strip().lower() in ('да','д','y','yes'):
        system.print_report(result)

def backup_create():
    root(); print('Создана копия:',backup.create())
def backup_list():
    root=STATE/'backups'
    for path in sorted(root.iterdir()) if root.exists() else []:
        if path.is_dir():
            try: m=backup.verify(path); print(path.name,m.get('label'),'OK')
            except (Error,OSError,ValueError,KeyError): print(path.name,'ERROR — неполная или повреждённая копия')
def choose_backup():
    folder=STATE/'backups'
    paths=sorted((p for p in folder.iterdir() if p.is_dir() and not p.is_symlink()),reverse=True) if folder.exists() else []
    print('Выберите резервную копию (новые сверху):')
    for i,path in enumerate(paths,1):
        try: label=read(path/'manifest.json').get('label','')
        except (OSError,ValueError,AttributeError): label='нет читаемого манифеста'
        print(f'{i}. {path.name} — {redact(str(label))}')
    if not paths: print('Локальных копий пока нет.')
    print(f'{len(paths)+1}. Ввести путь к другой копии\n0. Назад')
    while True:
        value=input('Выбор: ').strip()
        if value in ('0',''): return None
        if value.lower() in ('п','p') or value==str(len(paths)+1):
            path=input('Полный путь к каталогу копии: ').strip()
            return Path(path).resolve() if path else None
        if value.isascii() and value.isdigit() and len(value)<9 and 1<=int(value)<=len(paths): return paths[int(value)-1]
        print('Выберите номер из списка или 0.')

def backup_verify():
    source=choose_backup()
    if source is not None: print('Копия проверена:',len(backup.verify(source)['records']),'записей')
def backup_restore():
    supported(); source=choose_backup()
    if source is None: return
    manifest=backup.verify(source)
    print('Будут восстановлены:',*manifest['roots'],sep='\n'); confirm('Заменить перечисленные пути содержимым копии')
    # Snapshot the current state before restoring another point in time.
    undo=xui.undo_panel()+[{'args':['networkctl','reload'],'required':False},{'args':['systemctl','try-restart','systemd-resolved'],'required':False}]
    tx=Transaction('manual restore',manifest['roots'],undo,300).arm()
    try:
        was=active('x-ui'); run(['systemctl','stop','x-ui'],check=False); backup.restore(source); run(['systemctl','daemon-reload'])
        if was: run(['systemctl','start','x-ui']); xui.panel_health()
        if input('Копия включает сеть. Применить netplan/networkd/NetworkManager сейчас? [да/НЕТ]: ').strip().lower() in ('да','д','yes','y'):
            if list(Path('/etc/netplan').glob('*.yaml')): run(['netplan','apply'],timeout=60)
            elif active('NetworkManager'): run(['nmcli','connection','reload'])
            elif active('systemd-networkd'): run(['networkctl','reload'])
        finish(tx,'Восстановленное состояние проверено, SSH доступен')
    except BaseException: tx.rollback(); raise

TRANSACTION_STATES={'prepared':'подготовлено','armed':'ожидает подтверждения','rolling_back':'идёт откат','failed':'ошибка отката','committed':'подтверждено','rolled_back':'отменено'}

def transaction_entries():
    import re
    folder=STATE/'transactions'
    entries=[]
    for path in folder.iterdir() if folder.exists() else []:
        if path.is_symlink() or not path.is_dir() or not re.fullmatch('[0-9a-f]{32}',path.name): continue
        manifest=path/'transaction.json'
        if not manifest.is_file() or manifest.is_symlink(): continue
        try:
            data=read(manifest)
            if not isinstance(data,dict) or data.get('id')!=path.name or not isinstance(data.get('status'),str): raise ValueError('Некорректная запись')
            entries.append((path,data,manifest.stat().st_mtime))
        except (OSError,ValueError): print('Не удалось прочитать транзакцию:',path.name)
    return sorted(entries,key=lambda entry:(entry[2],entry[0].name),reverse=True)

def transaction_label(data):
    return redact(str(data.get('label','Без названия')))+' — '+TRANSACTION_STATES.get(data['status'],data['status'])

def transactions(raw=False):
    entries=transaction_entries()
    if not entries and not raw: print('История изменений пока пуста.')
    for path,data,_ in entries:
        if raw: print(path.name,data.get('label',''),data['status'])
        else: print(transaction_label(data),'| ID:',path.name)

def transaction_rollback():
    root()
    entries=[(path,data) for path,data,_ in transaction_entries() if data['status'] in ('armed','rolling_back','failed')]
    if not entries: print('Нет незавершённых изменений для отката. Для восстановления старого состояния используйте резервные копии.'); return
    print('Выберите незавершённое изменение. Откат восстановит файлы из резервной копии и может перезапустить службы.')
    for i,(path,data) in enumerate(entries,1): print(f'{i}. {transaction_label(data)}')
    print('0. Назад')
    while True:
        choice=input('Выбор: ').strip()
        if choice in ('0',''): return
        if choice.isascii() and choice.isdigit() and len(choice)<9 and 1<=int(choice)<=len(entries): break
        print('Выберите номер из списка или 0.')
    path,data=entries[int(choice)-1]
    confirm('Откатить изменение «'+transaction_label(data)+'»')
    rollback(path)
    print('Текущее состояние:',transaction_label(read(path/'transaction.json')))

def service_command(action, label):
    supported()
    confirm(label+' службу x-ui')
    run(['systemctl',action,'x-ui'])
    if action in ('start','restart'): xui.panel_health()
    print('Готово. Текущее состояние:', 'работает' if active('x-ui') else 'не работает')

def service_action():
    supported()
    while True:
        state='работает' if active('x-ui') else 'не работает'
        enabled=run(['systemctl','is-enabled','x-ui'],check=False).stdout.strip() or 'неизвестно'
        enabled={'enabled':'включён','disabled':'выключен','static':'управляется системой','not-found':'служба не найдена','masked':'заблокирован'}.get(enabled,enabled)
        print('\nСлужба x-ui: '+state+'; автозапуск: '+enabled)
        print('1. Запустить панель')
        print('2. Остановить панель')
        print('3. Перезапустить панель')
        print('4. Включить автозапуск при включении сервера')
        print('5. Отключить автозапуск')
        print('0. Назад')
        choice=input('Выбор: ').strip()
        if choice=='0': return
        actions={'1':('start','Запустить'),'2':('stop','Остановить'),'3':('restart','Перезапустить'),'4':('enable','Включить автозапуск для'),'5':('disable','Отключить автозапуск для')}
        if choice not in actions:
            print('Выберите число от 0 до 5.'); continue
        action,label=actions[choice]
        try:
            service_command(action,label)
            if action=='enable': print('Автозапуск включён; чтобы запустить панель сейчас, выберите пункт 1.')
        except (Error,OSError,ValueError) as e: print('Ошибка:',redact(str(e)))

def xray_check():
    print(run([xui.xray_binary(),'version']).stdout)
    path=Path(input('JSON Xray [/usr/local/x-ui/bin/config.json]: ').strip() or '/usr/local/x-ui/bin/config.json'); xui.validate_config(read(path)); print('Xray configuration OK')
def xray_logs():
    # Explicit display only, no persistent raw log collection.
    print(redact(run(['journalctl','-u','x-ui','-n','80','--no-pager']).stdout))
def client_probe():
    import getpass
    from routing import parse_vless
    print(redact(proxy.outbound_probe(parse_vless(getpass.getpass('VLESS-ссылка: ')))))

def quick():
    supported(); file=STATE/'quick-setup.json'; progress=read(file) if file.exists() else {'completed':[]}
    steps=[('prepare','Подготовить сервер',system.prepare),('panel','Установить 3x-ui',xui.install),('https','Настроить HTTPS (если нужен)',certificates.certificates),('access','Настроить доступ к панели (если нужно)',xui.configure),('reality','Создать VLESS Reality',proxy.reality),('client','Проверить клиентскую VLESS-ссылку',client_probe),('cascade','Настроить каскад (только для RU-сервера)',proxy.routing),('diagnostics','Проверить состояние сервера',report)]
    print('Мастер не переустанавливает и не меняет ничего автоматически. Если панель уже работает, пропустите установку.')
    index=0
    while index<len(steps):
        key,label,action=steps[index]; print('\nШаг',index+1,'из',len(steps),'—',label)
        if key in progress['completed']: print('Ранее отмечен выполненным. Текущее состояние не проверено.')
        print('1. Открыть шаг\n2. Пропустить / перейти дальше\n3. Предыдущий шаг\n0. Выйти (прогресс сохранён)')
        choice=input('Выбор: ').strip().lower()
        if choice in ('0','exit'): return
        if choice in ('3','back'): index=max(0,index-1); continue
        if choice in ('2','skip'): index+=1; continue
        if choice not in ('1','run'): continue
        try: action()
        except (Error,OSError,ValueError,KeyError) as e: print('Шаг не завершён:',redact(str(e))); continue
        if input('Отметить шаг выполненным? [да/НЕТ]: ').strip().lower() not in ('да','д','y','yes'): continue
        if key not in progress['completed']: progress['completed'].append(key)
        private_dir(STATE); write(file,progress); index+=1
    print('Все шаги просмотрены. Отмеченные и пропущенные шаги не заменяют проверку подключения.')

def diagnostic_run(online=False, detailed=False):
    if online: print('Будут проверены DNS, HTTPS и внешние IP; это может занять некоторое время.')
    result=system.diagnostics(online)
    if detailed: system.print_report(result)
    else: dashboard.print_diagnostics(result)
    print('Рекомендации:',*result.get('recommendations',[]),sep='\n  ')

def diagnostics_menu():
    select('Информация о сервере',[
        ('Состояние сервера',dashboard.print_status),
        ('Диагностика сервера',diagnostic_run),
        ('Проверить интернет',lambda:diagnostic_run(True)),
        ('Подробный отчёт',lambda:diagnostic_run(False,True))])

def panel_menu():
    select('Управление 3x-ui',[
        ('Запуск и остановка',service_action),
        ('Установка и обновление',xui.install),
        ('Адрес и порт панели',xui.configure),
        ('Логин и пароль',xui.credentials),
        ('SSL / HTTPS',certificates.certificates),
        ('Журнал ошибок',xray_logs),
        ('Оригинальное меню 3x-ui',xui.official_menu)],
        header=lambda:print('Статус:',dashboard.service_state()))

def xray_menu():
    select('Xray — расширенные операции',[
        ('Проверить версию и конфигурацию Xray',xray_check),
        ('Обновить Xray отдельно от панели',xui.xray_update)])

def vpn_menu():
    select('Настройка VPN',[
        ('Создать или изменить VPN',proxy.reality),
        ('Проверить ссылку VLESS',client_probe),
        ('Обслуживание Xray',xray_menu)])

def cascade_menu():
    select('Каскад RU — EU',[
        ('Настроить каскад',proxy.routing),
        ('Проверить ссылку второго сервера',client_probe)],
        intro='Каскад направляет VPN-трафик через второй VPS. Настройку запускайте на RU-сервере.')

def network_traffic():
    print('Сетевые счётчики интерфейсов (не месячный расход и не скорость).')
    print('Сбрасываются при перезагрузке или пересоздании интерфейса; не суммируются из-за виртуальных интерфейсов.')
    found=False
    for path in sorted(Path('/sys/class/net').glob('*')):
        if path.name=='lo': continue
        try:
            rx=int((path/'statistics/rx_bytes').read_text()); tx=int((path/'statistics/tx_bytes').read_text())
        except (OSError,ValueError): continue
        found=True; print(f'{path.name}: принято {rx/1024**3:.3f} ГиБ | отправлено {tx/1024**3:.3f} ГиБ')
    if not found: print('Нет доступных счётчиков.')

def network_advanced_menu():
    select('Расширенные настройки сети',[
        ('Проверить сохранность IP после перезагрузки',network.verify_persistent),
        ('Технические данные сети (JSON)',lambda:print(json.dumps(network.inspect(),ensure_ascii=False,indent=2)))])

def ip_header():
    addresses=dashboard.addresses()
    for key,label in (('inet','IPv4'),('inet6','IPv6')):
        print(label+':', ('; '.join(addresses.get(key,[])) or 'нет адресов') if addresses is not None else 'не удалось определить')

def ip_menu():
    select('Управление IP-адресами',[
        ('Сменить IPv4',lambda:ip_edit.edit('replace',4)),
        ('Сменить IPv6',lambda:ip_edit.edit('replace',6)),
        ('Добавить IP',lambda:ip_edit.edit('add')),
        ('Удалить IP',lambda:ip_edit.edit('delete')),
        ('Выбрать исходящий IP',network.change),
        ('Проверить IP',network.check_addresses),
        ('Откатить незавершённое изменение',transaction_rollback),
        ('Последняя проверка IP',network.show_saved_addresses)],header=ip_header)

def network_menu():
    select('Настройка интернета',[
        ('Проверить интернет',lambda:diagnostic_run(True)),
        ('Настроить DNS',system.dns),
        ('Расход трафика',network_traffic),
        ('Расширенные настройки сети',network_advanced_menu)])

def ssh_menu():
    select('Доступ к серверу по SSH',[
        ('Добавить публичный SSH-ключ',security.ssh_keys),
        ('Отключить SSH-пароль после проверки ключа',security.harden_ssh)])

def ports_menu():
    select('Управление портами',[
        ('Проверить порты и правила доступа',security.audit),
        ('Настроить разрешённые порты (UFW)',security.firewall),
        ('Ограничить доступ к панели по IP',security.restrict_panel)])

def security_menu():
    select('Безопасность',[
        ('Проверить безопасность',security.audit),
        ('Настроить SSH',ssh_menu),
        ('Защита от подбора пароля (Fail2ban)',security.fail2ban)])

def backup_menu():
    select('Резервные копии',[
        ('Создать копию',backup_create),
        ('Список копий',backup_list),
        ('Восстановить копию',backup_restore),
        ('Откатить незавершённое изменение',transaction_rollback),
        ('История изменений',transactions),
        ('Проверить копию',backup_verify)],
        intro='Сохраняются поддерживаемые настройки, а не весь диск VPS.')

def manager_update_menu():
    select('Обновление VPS Manager',[
        ('Установить изменения с GitHub (ветка main)',updates.github_update),
        ('Установить релиз из файла или настроенного источника',updates.update),
        ('Вернуть предыдущую версию менеджера',updates.previous)])

def advanced_menu():
    select('Обслуживание сервера',[
        ('Обновить Linux',system.upgrade),
        ('Установить зависимости',system.prepare),
        ('Настроить время',system.ntp),
        ('Обновить VPS Manager',manager_update_menu),
        ('Настроить новый VPS',quick),
        ('Справка',help_menu)])

def help_menu():
    print("""
КАК ПОЛЬЗОВАТЬСЯ VPS MANAGER
Введите цифру нужного пункта и нажмите Enter. 0 — назад или выход.
Если программа просит ввести адрес, пароль или другой параметр, следуйте подсказке.
Для подтверждений: 1 — да, 0 или пустой Enter — нет (также можно написать да/нет).
В отдельных мастерах читайте указанный вариант по умолчанию в квадратных скобках.

Первый запуск: 1 — посмотреть состояние. Затем 9 → 1 — сохранить копию настроек.
Новый пустой сервер: 10 → 5 — пошаговая настройка. Рабочий сервер не переустанавливайте.
Смена IP: 2 → 3 (добавить выданный хостингом адрес); подтвердите вход через новый IP.
Затем в новой SSH-сессии: 2 → 1 или 2, чтобы заменить старый адрес.
Если новый IP не работает через текущий шлюз, не удаляйте старый. Обратитесь к хостингу.
Рискованные сетевые изменения защищены таймером отката там, где он предусмотрен.
Обновление Linux и родное меню 3x-ui не имеют общего автоматического отката.

IP — адрес сервера; IPv4 выглядит как 203.0.113.10, IPv6 — как 2001:db8::10.
Маска (/24, /64 и т. п.) и шлюз (выход из сети) выдаются хостингом.
DNS — преобразует названия сайтов в IP. SSH — вход на сервер через терминал.
3x-ui — панель VPN; Xray — программа, которая передаёт VPN-трафик.
Каскад — передача трафика через второй сервер. Firewall — правила доступа.
""")


def menu():
    select('VPS Manager '+display_version(),[
        ('Информация о сервере',diagnostics_menu),
        ('Управление IP-адресами',ip_menu),
        ('Настройка интернета',network_menu),
        ('Управление 3x-ui',panel_menu),
        ('Настройка VPN',vpn_menu),
        ('Настройка каскада RU — EU',cascade_menu),
        ('Управление портами',ports_menu),
        ('Безопасность',security_menu),
        ('Резервные копии',backup_menu),
        ('Обслуживание сервера',advanced_menu)],header=dashboard.print_status,back='Выход',refresh=True)

def main():
    parser=argparse.ArgumentParser(description='VPS Manager — Debian 12/13, Ubuntu 22.04/24.04')
    parser.add_argument('--version',action='version',version=display_version())
    sub=parser.add_subparsers(dest='command')
    d=sub.add_parser('diagnose'); d.add_argument('--online',action='store_true'); d.add_argument('--json',action='store_true'); d.add_argument('--output')
    for command in ('menu','prepare','dns','ntp','backup','list-backups','restore','transactions','network','network-verify','xui','reality','routing','ssl','security','update','quick-setup','install-local'): sub.add_parser(command)
    v=sub.add_parser('verify'); v.add_argument('directory')
    r=sub.add_parser('rollback'); r.add_argument('id')
    args=parser.parse_args(); os.umask(0o077)
    try:
        if args.command=='diagnose':
            result=system.diagnostics(args.online)
            if args.output: write(args.output,redact(result))
            if args.json: print(json.dumps(redact(result),ensure_ascii=False,indent=2))
            else: system.print_report(result)
            return 1 if any(i['status']=='ERROR' for i in result['checks']) else 0
        if args.command=='verify': print('OK',len(backup.verify(args.directory)['records'])); return 0
        if args.command=='rollback':
            root()
            if not __import__('re').fullmatch('[0-9a-f]{32}',args.id): raise Error('Неверный ID.')
            rollback(STATE/'transactions'/args.id); return 0
        functions={'prepare':system.prepare,'dns':system.dns,'ntp':system.ntp,'backup':backup_create,'list-backups':backup_list,'restore':backup_restore,'transactions':lambda:transactions(raw=True),'network':network.change,'network-verify':network.verify_persistent,'xui':xui.install,'reality':proxy.reality,'routing':proxy.routing,'ssl':certificates.certificates,'security':security.firewall,'update':updates.update,'quick-setup':quick,'install-local':lambda:(supported(),updates.deploy(Path(__file__).resolve().parents[1]))}
        if args.command in ('list-backups','transactions'): functions[args.command](); return 0
        root()
        with lock(): functions.get(args.command,menu)()
    except (Error,OSError,ValueError,KeyError) as e:
        print('Ошибка:',redact(str(e)),file=sys.stderr); return 1
    except (KeyboardInterrupt,EOFError): print('\nВыход. Незавершённые сетевые транзакции откатятся по таймеру.'); return 130
    return 0
