import io, ipaddress, json, tempfile, unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch, Mock
from vpsmanager import cli, ip_edit as e
from vpsmanager.core import Error


def response(data=''):
    return SimpleNamespace(stdout=json.dumps(data) if not isinstance(data,str) else data,returncode=0)


class IpPlanTests(unittest.TestCase):
    def test_numeric_menu(self):
        with patch.object(cli,'select') as menu: cli.ip_menu()
        choices=menu.call_args.args[1]
        with patch.object(e,'edit') as edit:
            for i,expected in [(0,('replace',4)),(1,('replace',6)),(2,('add',)),(3,('delete',))]:
                choices[i][1](); edit.assert_called_with(*expected)
        self.assertEqual(choices[4][1],cli.network.change)
        self.assertEqual(choices[6][1],cli.transaction_rollback)

    def test_plan_replaces_with_existing_and_preserves_others(self):
        a,b,c=['192.0.2.'+str(i)+'/24' for i in (10,11,12)]
        self.assertEqual(e.planned([a,b,c],a,b),[b,c])
        self.assertEqual(e.planned([a,b],a,c),[c,b])
        self.assertEqual(e.planned([a,b],b,None),[a])
        self.assertEqual(e.planned([a],None,b),[a,b])
        for args in [([a],a,None),([a],None,a),([a],b,c)]:
            with self.assertRaises(Error): e.planned(*args)

    def test_validation(self):
        self.assertEqual(e.ip('2001:0db8::1/64',6),'2001:db8::1/64')
        self.assertEqual(e.ip('192.0.2.1/32',4),'192.0.2.1/32')
        for address,family in [('127.0.0.1/24',4),('192.0.2.0/24',4),('192.0.2.255/24',4),('fe80::1/64',6),('192.0.2.1',4),('192.0.2.1/24',6),('192.0.2.1/24;foo',4)]:
            with self.assertRaises(Error): e.ip(address,family)
        with self.assertRaises(Error): e.check_gateway('::1',6)

    def test_ssh_protection(self):
        for address in ('192.0.2.1','::ffff:192.0.2.1'):
            with patch.object(e,'ssh_endpoint',return_value=ipaddress.ip_address(address)),self.assertRaises(Error): e.guard_ssh('192.0.2.1/24')
        with patch.object(e,'ssh_endpoint',return_value=ipaddress.ip_address('192.0.2.2')): e.guard_ssh('192.0.2.1/24')
        with patch.object(e,'ssh_endpoint',return_value=None),patch.object(e.os,'ttyname',return_value='/dev/pts/0',create=True),self.assertRaises(Error): e.guard_ssh('192.0.2.1/24')
        with patch.object(e,'ssh_endpoint',return_value=None),patch.object(e.os,'ttyname',return_value='/dev/ttyS0',create=True): e.guard_ssh('192.0.2.1/24')

    def test_numeric_cancel(self):
        with patch.object(e,'supported'),patch.object(e,'live',return_value={'eth0':[]}),patch('builtins.input',return_value='0'),patch.object(e,'profile') as profile,redirect_stdout(io.StringIO()): e.edit('replace',4)
        profile.assert_not_called()


class ProfilesTests(unittest.TestCase):
    def test_ifupdown_add_and_replace_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); path=root/'interfaces'; path.write_text('auto lo\niface lo inet loopback\nauto eth0\niface eth0 inet static\n    address 192.0.2.10\n    netmask 255.255.255.0\n    gateway 192.0.2.1\n    dns-nameservers 1.1.1.1\niface eth0 inet6 static\n    address 2001:db8::10/64\n')
            p=e.ifupdown_profile('eth0',4,root); self.assertEqual(p.addresses,['192.0.2.10/24']); self.assertTrue(p.manual)
            p.persist(['192.0.2.10/24','192.0.2.11/24'],'192.0.2.1')
            p=e.ifupdown_profile('eth0',4,root); self.assertEqual(p.addresses,['192.0.2.10/24','192.0.2.11/24'])
            p.persist(['192.0.2.11/24'],'192.0.2.2')
            p=e.ifupdown_profile('eth0',4,root); self.assertEqual(p.addresses,['192.0.2.11/24']); self.assertEqual(p.gateway,'192.0.2.2')
            self.assertIn('dns-nameservers 1.1.1.1',path.read_text()); self.assertNotIn('vps-manager',path.read_text()); self.assertIn('2001:db8::10/64',path.read_text())

    def test_ifupdown_dynamic_and_custom_hooks_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); path=root/'interfaces'
            for contents in ('iface eth0 inet dhcp\n','iface eth0 inet static\n address 192.0.2.10/24\n post-up custom-script\n','source /tmp/custom\niface eth0 inet static\n address 192.0.2.10/24\n'):
                path.write_text(contents)
                with self.assertRaises(Error): e.ifupdown_profile('eth0',4,root)
                self.assertEqual(path.read_text(),contents)

    def test_netplan_preserves_other_family_and_routes(self):
        try: import yaml
        except ImportError: self.skipTest('PyYAML unavailable')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); dirs=[root/x for x in ('lib','etc','run')]
            for d in dirs: d.mkdir()
            path=dirs[1]/'01-static.yaml'; doc={'network':{'version':2,'ethernets':{'eth0':{'dhcp4':False,'accept-ra':False,'addresses':['192.0.2.10/24','2001:db8::10/64'],'routes':[{'to':'default','via':'192.0.2.1','metric':100},{'to':'default','via':'2001:db8::1'}],'nameservers':{'addresses':['1.1.1.1']}}}}}
            path.write_text(yaml.safe_dump(doc)); p=e.netplan_profile('eth0',4,dirs); p.persist(['192.0.2.11/24'],'192.0.2.2')
            entry=yaml.safe_load(path.read_text())['network']['ethernets']['eth0']; self.assertEqual(set(entry['addresses']),{'192.0.2.11/24','2001:db8::10/64'}); self.assertEqual(entry['routes'][0],{'to':'default','via':'192.0.2.2','metric':100}); self.assertEqual(entry['routes'][1]['via'],'2001:db8::1'); self.assertEqual(entry['nameservers'],{'addresses':['1.1.1.1']})
            (dirs[2]/'override.yaml').write_text(yaml.safe_dump(doc))
            with self.assertRaises(Error): e.netplan_profile('eth0',4,dirs)

    def test_networkmanager_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); conn='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
            (root/'wired.nmconnection').write_text('[connection]\nuuid='+conn+'\n')
            outputs={'ipv4.method':'manual','ipv4.addresses':'192.0.2.10/24,192.0.2.11/24','ipv4.gateway':'192.0.2.1'}
            def execute(args,**kw):
                if 'GENERAL.CON-UUID' in args: return response(conn)
                if 'show' in args: return response(outputs[args[args.index('-g')+1]])
                return response()
            with patch.object(e,'run',side_effect=execute) as run:
                p=e.nm_profile('eth0',4,root); self.assertEqual(p.addresses,['192.0.2.10/24','192.0.2.11/24']); p.persist(['192.0.2.11/24'],'192.0.2.2')
                run.assert_called_with(['nmcli','connection','modify',conn,'ipv4.addresses','192.0.2.11/24','ipv4.gateway','192.0.2.2'])
                self.assertEqual(p.paths,[str(root)])
                outputs['ipv4.method']='auto'
                with self.assertRaises(Error): e.nm_profile('eth0',4,root)

    def test_networkd_preserves_other_sections(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); path=root/'10-eth0.network'; path.write_text('[Match]\nName=eth0\n\n[Network]\nDHCP=no\nIPv6AcceptRA=no\nAddress=192.0.2.10/24\nGateway=192.0.2.1\nAddress=2001:db8::10/64\nDNS=1.1.1.1\n\n[Link]\nRequiredForOnline=yes\n')
            with patch.object(e,'run',return_value=response('Network File: '+str(path))):
                p=e.networkd_profile('eth0',4,[root]); self.assertEqual(p.addresses,['192.0.2.10/24']); p.persist(['192.0.2.11/24'],'192.0.2.2')
                p=e.networkd_profile('eth0',4,[root]); self.assertEqual(p.addresses,['192.0.2.11/24']); self.assertEqual(p.gateway,'192.0.2.2')
            for v in ('[Match]','[Link]','Address=2001:db8::10/64','DNS=1.1.1.1','RequiredForOnline=yes'): self.assertIn(v,path.read_text())


class FlowTests(unittest.TestCase):
    def run_flow(self,op,answers,before,after,fail_apply=False,deny=False):
        p=e.Profile('mock',['/tmp/config'],before['eth0'],'192.0.2.1',Mock(),[['apply']],[['undo']]); tx=Mock(); tr=Mock(return_value=tx)
        def execute(args,**kw):
            if args[0]=='apply' and fail_apply: raise Error('apply failed')
            if 'rule' in args: return response([{'priority':0},{'priority':32766},{'priority':32767}])
            if 'get' in args: return response([{'dev':'eth0','prefsrc':after['eth0'][0].split('/')[0]}])
            if 'route' in args: return response([{'gateway':'192.0.2.1','dev':'eth0'}])
            return response()
        with patch.object(e,'supported'),patch.object(e,'live',side_effect=[before,after]),patch.object(e,'profile',return_value=p),patch.object(e,'guard_ssh'),patch.object(e,'run',side_effect=execute),patch.object(e,'Transaction',tr),patch.object(e,'finish',side_effect=Error('denied') if deny else None) as finish,patch('builtins.input',side_effect=answers),redirect_stdout(io.StringIO()):
            if fail_apply or deny:
                with self.assertRaises(Error): e.edit(op,4)
            else: e.edit(op,4)
        return p,tx,tr,finish

    def test_replace_success(self):
        a,b='192.0.2.10/24','192.0.2.11/24'
        p,tx,tr,finish=self.run_flow('replace',['1','1',b,'да','','да'],{'eth0':[a]},{'eth0':[b]})
        tx.arm.assert_called_once(); p.persist.assert_called_once_with([b],'192.0.2.1'); finish.assert_called_once(); tx.rollback.assert_not_called(); self.assertEqual(tr.call_args.args[3],300)

    def test_replace_existing(self):
        a,b='192.0.2.10/24','192.0.2.11/24'
        p,tx,_,_=self.run_flow('replace',['1','1','1','да','','да'],{'eth0':[a,b]},{'eth0':[b]})
        p.persist.assert_called_once_with([b],'192.0.2.1')

    def test_add_and_delete(self):
        a,b='192.0.2.10/24','192.0.2.11/24'
        p,_,_,_=self.run_flow('add',['1',b,'да','да'],{'eth0':[a]},{'eth0':[a,b]}); p.persist.assert_called_once_with([a,b],'192.0.2.1')
        p,_,_,_=self.run_flow('delete',['1','2','да'],{'eth0':[a,b]},{'eth0':[a]}); p.persist.assert_called_once_with([a],'192.0.2.1')

    def test_apply_failure_and_refusal_rollback(self):
        a,b='192.0.2.10/24','192.0.2.11/24'
        for fail,deny in [(True,False),(False,True)]:
            _,tx,_,_=self.run_flow('add',['1',b,'да','да'],{'eth0':[a]},{'eth0':[a,b]},fail,deny); tx.rollback.assert_called_once()

    def test_dynamic_or_unknown_address_does_not_arm(self):
        p=e.Profile('mock',[],['192.0.2.10/24'],'',Mock(),[],[])
        with patch.object(e,'supported'),patch.object(e,'live',return_value={'eth0':['192.0.2.10/24','192.0.2.12/24']}),patch.object(e,'profile',return_value=p),patch('builtins.input',side_effect=['1','192.0.2.11/24','да']),patch.object(e,'Transaction') as tx,redirect_stdout(io.StringIO()):
            with self.assertRaises(Error): e.edit('add',4)
        tx.assert_not_called(); p.persist.assert_not_called()
