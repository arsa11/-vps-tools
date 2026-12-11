"""Local read-only summary. No public network calls or automatic changes."""
import json
import shutil
import socket
from .core import Error, os_info, run


def command(args):
    try:
        result=run(args,check=False,timeout=2)
        return result.stdout.strip() if result.returncode==0 else None
    except (Error,OSError):
        return None


def addresses():
    raw=command(['ip','-j','address','show','scope','global'])
    try:
        interfaces=json.loads(raw)
        return {family:[str(a['local'])+'/'+str(a['prefixlen']) for i in interfaces for a in i.get('addr_info',[]) if a.get('family')==family and a.get('local') and 'prefixlen' in a] for family in ('inet','inet6')}
    except (ValueError,TypeError,KeyError,AttributeError):
        return None


def service_state():
    raw=command(['systemctl','show','x-ui','-p','LoadState','-p','ActiveState'])
    fields=dict(line.split('=',1) for line in (raw or '').splitlines() if '=' in line)
    if fields.get('LoadState')=='not-found': return 'служба не найдена'
    return {'active':'служба запущена','inactive':'служба остановлена','failed':'ошибка службы','activating':'запускается','deactivating':'останавливается'}.get(fields.get('ActiveState'),'состояние неизвестно')


def print_status():
    print('─'*52)
    print('Сервер:',socket.gethostname(),'|',os_info().get('PRETTY_NAME','ОС неизвестна'))
    print('3x-ui:',service_state())
    ips=addresses()
    for key,label in (('inet','IPv4'),('inet6','IPv6')):
        values=ips.get(key,[]) if ips is not None else []
        print(label+' (назначенные серверу):',', '.join(values) if values else 'нет назначенных адресов этого типа' if ips is not None else 'не удалось определить')
    try:
        disk=shutil.disk_usage('/'); print(f'Диск /: свободно {disk.free/1024**3:.1f} из {disk.total/1024**3:.1f} ГиБ')
    except OSError: print('Диск: неизвестно')
    print('Внешний IP: 2 → 6. Интернет: 3 → 1.')
    print('─'*52)


def print_diagnostics(report):
    """Do not turn command exit status into an unsupported claim about health."""
    for item in report.get('checks',[]):
        name=item['name']; status=item['status']; detail=item.get('detail','').strip()
        if name=='Ошибки пакетов' and detail and status=='OK': status='WARN'
        if name=='3x-ui':
            summary={'active':'служба запущена','inactive':'служба остановлена','failed':'ошибка службы'}.get(detail,'проверьте состояние службы')
        elif name=='IPv6 default' and status!='OK': summary='маршрут не подтверждён; это допустимо без IPv6 от провайдера'
        elif name=='Диск' or name=='ОС': summary=detail
        elif name=='NTP': summary='время синхронизировано' if status=='OK' else 'синхронизация не подтверждена'
        elif name.startswith('Исходящий адрес') and status=='OK': summary=next((x for x in detail.splitlines() if x.startswith('ip=')),'ответ получен; IP не распознан').replace('ip=','IP: ',1)
        else: summary='команда выполнена; детали в полном отчёте' if status=='OK' else 'нужно проверить подробности'
        print(f"[{ {'OK':'OK','WARN':'ВНИМАНИЕ','ERROR':'ОШИБКА'}.get(status,status) }] {name}: {summary}")
    print('Это проверки на сервере, не гарантия внешней доступности панели или VPN.')
