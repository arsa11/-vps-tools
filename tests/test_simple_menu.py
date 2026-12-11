import io, json, tempfile, unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch, Mock
from vpsmanager import cli, dashboard

class SimpleMenuTests(unittest.TestCase):
    def test_refresh_and_exit_do_not_call_actions(self):
        action=Mock(); header=Mock()
        with patch('builtins.input',side_effect=['','0']), redirect_stdout(io.StringIO()):
            cli.select('test',[('action',action)],header=header,refresh=True)
        self.assertEqual(header.call_count,2); action.assert_not_called()
    def test_dashboard_failed_commands_are_unknown(self):
        with patch.object(dashboard,'command',return_value=None):
            self.assertIsNone(dashboard.addresses())
            self.assertEqual(dashboard.service_state(),'состояние неизвестно')
    def test_dashboard_distinguishes_service_states(self):
        with patch.object(dashboard,'command',return_value='LoadState=not-found\nActiveState=inactive'):
            self.assertEqual(dashboard.service_state(),'служба не найдена')
    def test_local_addresses(self):
        value=[{'addr_info':[{'family':'inet','local':'10.0.0.2','prefixlen':24}]}]
        with patch.object(dashboard,'command',return_value=json.dumps(value)):
            self.assertEqual(dashboard.addresses(),{'inet':['10.0.0.2/24'],'inet6':[]})
    def test_choose_backup_by_number(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); folder=root/'backups'/'2026-test'; folder.mkdir(parents=True)
            with patch.object(cli,'STATE',root),patch('builtins.input',return_value='1'),redirect_stdout(io.StringIO()):
                self.assertEqual(cli.choose_backup(),folder)
    def test_restore_cancel_does_not_verify(self):
        with patch.object(cli,'supported'),patch.object(cli,'choose_backup',return_value=None),patch.object(cli.backup,'verify') as verify:
            cli.backup_restore(); verify.assert_not_called()
    def test_quick_cancelled_step_not_recorded(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            with patch.object(cli,'STATE',root),patch.object(cli,'supported'),patch.object(cli.system,'prepare'),patch('builtins.input',side_effect=['1','','0']),redirect_stdout(io.StringIO()):
                cli.quick()
            self.assertFalse((root/'quick-setup.json').exists())
