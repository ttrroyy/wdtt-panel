import json
import tempfile
import sqlite3
import unittest
from pathlib import Path
from unittest.mock import patch
import fleet

class FleetTests(unittest.TestCase):
    def test_create_preserves_jitsi_url_only_for_olcrtc(self):
        with patch.object(fleet, 'local_api', side_effect=lambda data: data), patch.object(fleet, 'read', return_value={'public_ip':'192.0.2.1'}):
            for engine, expected in [('olcrtc', 'https://meet.example.org/jitsi/'), ('openflux', '192.0.2.1')]:
                request = dict(op='create', engine=engine, host='https://meet.example.org/jitsi/')
                self.assertEqual(fleet.rpc(dict(op='protocols', request=request))['host'], expected)


    def test_rename_keeps_node_identity_and_private_fields(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(fleet,'ROOT',Path(folder)), patch.object(fleet,'ensure_local'):
            node=dict(id='n-one',name='Before',address='192.0.2.1',api_key='private')
            fleet.atomic(fleet.ROOT/'state.json',{'nodes':[node]})
            public=fleet.api({'op':'rename','node_id':'n-one','name':'  After  '})
            self.assertEqual(public,dict(id='n-one',name='After',address=node['address']))
            self.assertEqual(fleet.state()['nodes'],[dict(node,name='After')])

    def test_pairing_preserves_existing_node_users_and_adds_owner_membership(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            with sqlite3.connect(root/'panel.db') as db:
                db.executescript("CREATE TABLE wdtt_users(password TEXT PRIMARY KEY,sub_id TEXT UNIQUE,comment TEXT,up_bytes INTEGER,down_bytes INTEGER,last_seen_at INTEGER);CREATE TABLE vpn_user_inbounds(sub_id TEXT PRIMARY KEY,protocols TEXT);CREATE TABLE wdtt_global(id INTEGER,main_password TEXT,users_rev INTEGER);INSERT INTO wdtt_users VALUES('owner-password','owner-sub','ADMIN',0,0,0);INSERT INTO wdtt_global VALUES(1,'owner-password',0);")
            snapshot=dict(profiles=[dict(id='wdtt',name='WDTT',present=True)],users=dict(rows=[dict(password='node-password',sub_id='node-sub',comment='ADMIN',up_bytes=100,down_bytes=200,last_seen_at=0)],memberships={'node-sub':['wdtt']}))
            with patch.object(fleet,'BASE',root),patch.object(fleet,'ROOT',root/'fleet'):fleet.adopt_users(dict(id='n-one',name='Amsterdam'),snapshot)
            with sqlite3.connect(root/'panel.db') as db:
                self.assertEqual(db.execute("SELECT password,up_bytes,down_bytes FROM wdtt_users WHERE sub_id='node-sub'").fetchone(),('node-password',0,0))
                self.assertEqual(json.loads(db.execute("SELECT protocols FROM vpn_user_inbounds WHERE sub_id='owner-sub'").fetchone()[0]),['n-one--wdtt'])
                self.assertEqual(json.loads(db.execute("SELECT protocols FROM vpn_user_inbounds WHERE sub_id='node-sub'").fetchone()[0]),['n-one--wdtt'])

    def test_node_sync_preserves_manual_pause_and_local_counters(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(fleet,'BASE',Path(folder)), patch.object(fleet.urllib.request,'urlopen'):
            path=Path(folder)/'panel.db'
            with sqlite3.connect(path) as db:
                db.executescript("""
                    CREATE TABLE wdtt_users(password TEXT PRIMARY KEY,sub_id TEXT UNIQUE,is_deactivated INTEGER,
                        total_bytes INTEGER,up_bytes INTEGER,down_bytes INTEGER,last_seen_at INTEGER);
                    CREATE TABLE vpn_user_inbounds(sub_id TEXT PRIMARY KEY,protocols TEXT);
                    CREATE TABLE wdtt_global(id INTEGER,main_password TEXT,users_rev INTEGER);
                    CREATE TABLE panel_config(id INTEGER,session_key TEXT);
                    INSERT INTO wdtt_global VALUES(1,'owner',0);
                    INSERT INTO panel_config VALUES(1,'test-token');
                    INSERT INTO wdtt_users VALUES('member','sub',0,0,9,14,20);
                """)
                user=dict(password='member',sub_id='sub',is_deactivated=2,total_bytes=100,up_bytes=0,down_bytes=0,last_seen_at=0)
                payload=dict(node_id='n-one',users=dict(main='owner',rows=[user],memberships={'sub':['n-one--qwdtt']}))
                for flags in (2,3,1,0):
                    user['is_deactivated']=flags
                    fleet.sync_users(payload)
                    self.assertEqual(db.execute("SELECT is_deactivated,total_bytes,up_bytes,down_bytes FROM wdtt_users WHERE sub_id='sub'").fetchone(),(flags,0,9,14))
                    self.assertEqual(db.execute("SELECT protocols FROM vpn_user_inbounds WHERE sub_id='sub'").fetchone()[0],'["qwdtt"]')
            db.close()

    def test_routing_scopes_inbounds_to_nodes_and_keeps_global_users(self):
        config=dict(outbounds=[dict(tag='direct',protocol='freedom')],routing=dict(rules=[
            dict(inboundTag=['vpn-wdtt'],outboundTag='local'),
            dict(inboundTag=['vpn-node-n-one--wdtt'],outboundTag='selected'),
            dict(inboundTag=['vpn-node-n-two--qwdtt'],outboundTag='another'),
            dict(inboundTag=['vpn-user-alice'],outboundTag='blocked'),
            dict(domain=['example.org'],outboundTag='direct')]))
        result=fleet.node_routing(config,'n-one')
        self.assertEqual([r['outboundTag'] for r in result['routing']['rules']],['selected','blocked','direct'])
        self.assertEqual(result['routing']['rules'][0]['inboundTag'],['vpn-wdtt'])
        self.assertEqual(config['routing']['rules'][1]['inboundTag'],['vpn-node-n-one--wdtt'])
        self.assertNotIn('inbounds',result)

    def test_cloned_images_with_one_machine_id_are_different_vps(self):
        # Hosting images often share /etc/machine-id: only this install's id and the SSH host key tell VPS apart.
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(fleet,'BASE',Path(folder)):
                own=fleet.instance_id()
                self.assertEqual(own,fleet.instance_id())
                nodes=[dict(machine_id='a'*32,fingerprint='SHA256:one',instance_id='b'*32)]
                self.assertEqual(fleet.duplicate_vps(nodes,'','SHA256:two'),'')
                self.assertEqual(fleet.duplicate_vps(nodes,'c'*32,'SHA256:two'),'')
                self.assertIn('её же',fleet.duplicate_vps(nodes,own,'SHA256:two'))
                self.assertIn('уже',fleet.duplicate_vps(nodes,'','SHA256:one'))
                self.assertIn('уже',fleet.duplicate_vps(nodes,'b'*32,''))

    def test_node_api_keys_are_never_in_public_inventory(self):
        node=dict(id='n-one',api_key='secret',server_key='old-secret',client_key='old-secret',name='Node')
        public=fleet.public_node(node)
        self.assertNotIn('api_key',public)
        self.assertNotIn('server_key',public)
        self.assertNotIn('client_key',public)

    def test_heartbeat_uses_controller_clock_and_rejects_a_different_node(self):
        node=dict(machine_id='expected')
        snapshot=dict(role='node',machine_id='expected',controller_seen_at=1)
        with patch.object(fleet,'remote',return_value=snapshot),patch.object(fleet.time,'time',return_value=42):
            self.assertEqual(fleet.verified_snapshot(node)['controller_seen_at'],42)
            snapshot['machine_id']='another'
            with self.assertRaises(ValueError):fleet.verified_snapshot(node)

    def test_inventory_reports_stale_nodes_without_changing_pairing_status(self):
        node=dict(id='n-one',status='ready',api_url='https://node.example',api_key='secret')
        snapshot=dict(controller_seen_at=100)
        self.assertEqual(fleet.node_inventory(node,{},100)['connection_status'],'pending')
        self.assertEqual(fleet.node_inventory(node,snapshot,160)['connection_status'],'online')
        stale=fleet.node_inventory(node,snapshot,161)
        self.assertEqual(stale['connection_status'],'stale')
        self.assertEqual(stale['status'],'ready')
        self.assertEqual(stale['transport'],'api')
        self.assertNotIn('api_key',stale)
        self.assertEqual(fleet.node_inventory(dict(node,error='timeout'),snapshot,160)['connection_status'],'unavailable')
        local=fleet.node_inventory(dict(id='local',status='ready'),{},161)
        self.assertEqual((local['connection_status'],local['transport']),('online','local'))

    def test_loopback_and_plain_http_api_urls_are_rejected_before_connecting(self):
        with patch.object(fleet,'remote') as remote:
            for url in ('http://node.example','https://user:pass@node.example','https://node.example/path','https://node.example?token=abc'):
                with self.assertRaises(ValueError):fleet.add_api_node(dict(name='Node',api_url=url,api_key='wdtt_api_'+'A'*43))
            remote.assert_not_called()

if __name__=='__main__':unittest.main()
