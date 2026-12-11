import io, json, tempfile, unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
from vpsmanager import cli

class MenuReworkTests(unittest.TestCase):
    def test_main_menu_ten_sections(self):
        with patch.object(cli, 'select') as select:
            cli.menu()
        choices=select.call_args.args[1]
        self.assertEqual([action for _,action in choices], [cli.diagnostics_menu,cli.ip_menu,cli.network_menu,cli.panel_menu,cli.vpn_menu,cli.cascade_menu,cli.ports_menu,cli.security_menu,cli.backup_menu,cli.advanced_menu])
    def test_xray_submenu_only_in_vpn(self):
        for menu in (cli.panel_menu, cli.advanced_menu, cli.vpn_menu):
            with patch.object(cli,'select') as select:
                menu()
            self.assertEqual(sum(action==cli.xray_menu for _,action in select.call_args.args[1]), int(menu==cli.vpn_menu))
    def test_numeric_navigation(self):
        with patch.object(cli.dashboard,'print_status'),patch.object(cli.system,'diagnostics',return_value={'checks':[],'recommendations':[]}) as diagnose,patch('builtins.input',side_effect=['1','3','0','0']),redirect_stdout(io.StringIO()):
            cli.menu()
        diagnose.assert_called_once_with(True)
    def test_bad_numeric_input(self):
        with patch('builtins.input',side_effect=['²','9'*10000,'0']),redirect_stdout(io.StringIO()):
            cli.select('test',[])
    def test_rollback_only_unfinished(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); paths={}
            for i,status in enumerate(('committed','failed','rolled_back')):
                ident=str(i)*32; p=root/'transactions'/ident; p.mkdir(parents=True); paths[status]=p
                (p/'transaction.json').write_text(json.dumps({'id':ident,'label':'test '+status,'status':status}))
            with patch.object(cli,'STATE',root),patch.object(cli,'root'),patch.object(cli,'confirm') as confirm,patch.object(cli,'rollback') as rollback,patch('builtins.input',side_effect=['1']),redirect_stdout(io.StringIO()) as out:
                cli.transaction_rollback()
            rollback.assert_called_once_with(paths['failed']); confirm.assert_called_once()
            self.assertNotIn('test committed',out.getvalue()); self.assertNotIn('test rolled_back',out.getvalue())
    def test_rollback_cancel(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); ident='a'*32; p=root/'transactions'/ident; p.mkdir(parents=True)
            (p/'transaction.json').write_text(json.dumps({'id':ident,'label':'test','status':'armed'}))
            with patch.object(cli,'STATE',root),patch.object(cli,'root'),patch.object(cli,'confirm') as confirm,patch.object(cli,'rollback') as rollback,patch('builtins.input',return_value='0'),redirect_stdout(io.StringIO()):
                cli.transaction_rollback()
            confirm.assert_not_called(); rollback.assert_not_called()
    def test_choose_external_backup_by_number(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            with patch.object(cli,'STATE',root),patch('builtins.input',side_effect=['1',str(root/'external')]),redirect_stdout(io.StringIO()):
                self.assertEqual(cli.choose_backup(),root/'external')
    def test_traffic_counters(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for iface in ('lo','eth0'):
                p=root/iface/'statistics'; p.mkdir(parents=True); (p/'rx_bytes').write_text(str(1024**3)); (p/'tx_bytes').write_text(str(2*1024**3))
            with patch.object(cli,'Path',return_value=root),redirect_stdout(io.StringIO()) as out:
                cli.network_traffic()
            self.assertIn('eth0: принято 1.000 ГиБ | отправлено 2.000 ГиБ',out.getvalue()); self.assertNotIn('lo:',out.getvalue())

    def test_new_menu_actions(self):
        for menu, action, index in [(cli.cascade_menu,cli.proxy.routing,0),(cli.ports_menu,cli.security.firewall,1),(cli.network_menu,cli.system.dns,1),(cli.advanced_menu,cli.help_menu,5)]:
            with patch.object(cli,'select') as select:
                menu()
            self.assertEqual(select.call_args.args[1][index][1],action)

    def test_ip_navigation_and_cancel(self):
        with patch.object(cli.dashboard,'print_status'),patch.object(cli.dashboard,'addresses',return_value={'inet':['192.0.2.1/24'],'inet6':[]}),patch.object(cli.ip_edit,'edit') as edit,patch('builtins.input',side_effect=['2','1','2','3','4','0','0']),redirect_stdout(io.StringIO()):
            cli.menu()
        self.assertEqual([c.args for c in edit.call_args_list],[('replace',4),('replace',6),('add',),('delete',)])
