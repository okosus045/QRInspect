import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

import qrinspect as qr

SCRIPT=Path(qr.__file__).resolve();FIX=Path(__file__).parent/'fixtures'

class InspectionTests(unittest.TestCase):
    def test_public_root_visible(self):
        r=qr.inspect('https://example.test/');self.assertEqual(r.kind,'Web URL');self.assertFalse(r.hidden);self.assertTrue(r.copy_allowed);self.assertEqual(dict(r.fields)['Host'],'example.test')
    def test_http_warning(self):self.assertTrue(any('encrypt' in w for w in qr.inspect('http://example.test/').warnings))
    def test_userinfo_actual_host_and_redaction(self):
        r=qr.inspect('https://trusted.test:demo-secret@actual.test/');s=json.dumps(r.as_dict());self.assertNotIn('demo-secret',s);self.assertNotIn('trusted.test',s);self.assertEqual(dict(r.fields)['Host'],'actual.test');self.assertFalse(r.copy_allowed);self.assertTrue(any('userinfo' in w for w in r.warnings))
    def test_url_hidden_path_query_and_fragment(self):
        r=qr.inspect('https://example.test/private-id-123?token=sample-secret#private-fragment');s=json.dumps(r.as_dict());self.assertTrue(r.hidden);self.assertFalse(r.copy_allowed)
        for secret in ('private-id-123','sample-secret','private-fragment'):self.assertNotIn(secret,s)
        self.assertIn('Path',dict(r.fields));self.assertIn('Query',dict(r.fields));self.assertIn('Fragment',dict(r.fields))
    def test_unicode_and_punycode(self):
        for address in ('https://xn--e1afmkfd.test/','https://пример.test/'):
            r=qr.inspect(address);self.assertTrue(any('Internationalized' in w for w in r.warnings));self.assertIn('IDNA representation',dict(r.fields))
    def test_ip_and_private(self):
        for host in ('127.0.0.1','[::1]','192.168.10.1'):
            r=qr.inspect(f'http://{host}/');self.assertTrue(any('IP literal' in w for w in r.warnings));self.assertTrue(any('Private/local' in w for w in r.warnings))
    def test_numeric_ip(self):self.assertTrue(any('Numeric-looking' in w for w in qr.inspect('https://2130706433/').warnings))
    def test_nonstandard_port(self):self.assertTrue(any('Non-default port' in w for w in qr.inspect('https://example.test:8443/').warnings))
    def test_invalid_port(self):self.assertTrue(qr.inspect('https://example.test:99999/').hidden)
    def test_protocol_relative(self):self.assertTrue(any('Protocol-relative' in w for w in qr.inspect('//example.test/').warnings))
    def test_escaped_terminal_controls(self):
        r=qr.inspect('https://example.test/\x1b[31m');self.assertTrue(r.hidden);self.assertIn('\\u001b',r.as_dict(True)['payload']);self.assertNotIn('\x1b',r.as_dict(True)['payload'])
    def test_bidi_hidden(self):self.assertTrue(qr.inspect('https://exam\u202eple.test/').hidden)
    def test_wifi_hidden(self):
        r=qr.inspect('WIFI:T:WPA;S:EXAMPLE;P:synthetic-secret;;');self.assertEqual(r.kind,'Wi-Fi credentials');self.assertFalse(r.copy_allowed);self.assertNotIn('synthetic-secret',json.dumps(r.as_dict()))
    def test_otp_hidden(self):
        r=qr.inspect('otpauth://totp/demo?secret=EXAMPLE');self.assertIn('Authenticator',r.kind);self.assertNotIn('EXAMPLE',json.dumps(r.as_dict()));self.assertFalse(r.copy_allowed)
    def test_contacts_payments_hidden(self):
        for text in ('mailto:test@example.test','tel:+12345','bitcoin:sample?amount=1','MECARD:N:Demo;TEL:123;','BEGIN:VCARD\nFN:Demo'):
            r=qr.inspect(text);self.assertTrue(r.hidden);self.assertFalse(r.copy_allowed);self.assertIsNone(r.as_dict()['payload'])
    def test_custom_uris_not_launched(self):
        r=qr.inspect('intent://example.test/#Intent;scheme=sample;end');self.assertIn('URI',r.kind);self.assertTrue(r.hidden);self.assertFalse(r.copy_allowed)
    def test_plain_text_hidden_and_reveal(self):
        r=qr.inspect('hello world');self.assertTrue(r.hidden);self.assertIsNone(r.as_dict()['payload']);self.assertEqual(r.as_dict(True)['payload'],'hello world')
    def test_possible_secret_text(self):
        r=qr.inspect('password: demo');self.assertEqual(r.kind,'Possible secret');self.assertFalse(r.copy_allowed)
    def test_over_limit(self):
        with self.assertRaises(ValueError):qr.inspect('x'*(qr.MAX_PAYLOAD+1))
    def test_no_network_during_text_inspection(self):
        with mock.patch('socket.socket',side_effect=AssertionError('network prohibited')):
            qr.inspect('https://example.test/?q=demo')
    def test_cli_redaction_and_reveal(self):
        cmd=[sys.executable,str(SCRIPT),'--stdin','--json'];payload='WIFI:T:WPA;S:DEMO;P:sample-secret;;'
        r=subprocess.run(cmd,input=payload,text=True,capture_output=True,timeout=10);self.assertEqual(r.returncode,0);self.assertNotIn('sample-secret',r.stdout);self.assertIsNone(json.loads(r.stdout)['results'][0]['payload'])
        r=subprocess.run(cmd+['--reveal'],input=payload,text=True,capture_output=True,timeout=10);self.assertEqual(r.returncode,0);self.assertIn('sample-secret',r.stdout);self.assertIn('Warning',r.stderr)
    def test_missing_and_unsupported_image(self):
        with tempfile.TemporaryDirectory() as name:
            p=Path(name)/'x.txt';p.write_text('x')
            with self.assertRaises(qr.DecodeError):qr.decode_image(p)
            with self.assertRaises(qr.DecodeError):qr.decode_image(Path(name)/'missing.png')
    def test_cancel_before_decode(self):
        cancel=threading.Event();cancel.set()
        with self.assertRaises(qr.DecodeCancelled):qr.decode_image(FIX/'public-url.png',cancel)
    def test_worker_timeout(self):
        with mock.patch('qrinspect.subprocess.Popen') as popen:
            proc=popen.return_value;proc.poll.return_value=None
            with self.assertRaises(qr.DecodeError):qr.decode_image(FIX/'public-url.png',timeout=0)
            proc.kill.assert_called_once()
    def test_no_opencv_error(self):
        with mock.patch.dict(sys.modules,{'cv2':None}):
            with self.assertRaises(qr.DecodeError):qr._worker(FIX/'public-url.png')

@unittest.skipUnless(importlib.util.find_spec('cv2') is not None,'Optional OpenCV not installed')
class RealDecodeTests(unittest.TestCase):
    def test_public_qr(self):self.assertEqual(qr.decode_image(FIX/'public-url.png')['payloads'],['https://example.test/'])
    def test_wifi_qr(self):
        r=qr.decode_image(FIX/'synthetic-wifi.png');self.assertEqual(qr.inspect(r['payloads'][0]).kind,'Wi-Fi credentials');self.assertNotIn('synthetic-not-real',json.dumps(qr.inspect(r['payloads'][0]).as_dict()))
    def test_multi_qr(self):
        r=qr.decode_image(FIX/'multi.png');self.assertEqual({qr.inspect(x).kind for x in r['payloads']},{'Web URL','Wi-Fi credentials'})
    def test_blank_image(self):self.assertFalse(qr.decode_image(FIX/'blank.png')['payloads'])
    def test_cli_image_redaction(self):
        r=subprocess.run([sys.executable,str(SCRIPT),'--image',str(FIX/'synthetic-wifi.png'),'--json'],capture_output=True,text=True,timeout=20);self.assertEqual(r.returncode,0,r.stderr);self.assertNotIn('synthetic-not-real',r.stdout);self.assertIsNone(json.loads(r.stdout)['results'][0]['payload'])
    def test_bad_image(self):
        with tempfile.TemporaryDirectory() as name:
            p=Path(name)/'bad.png';p.write_bytes(b'Not a PNG')
            with self.assertRaises(qr.DecodeError):qr.decode_image(p)

try:import tkinter as tk;import gui
except ImportError:tk=gui=None

@unittest.skipIf(gui is None,'Tk not installed')
class GuiTest(unittest.TestCase):
    def test_gui_hidden_wifi_when_display_available(self):
        try:root=tk.Tk()
        except tk.TclError as exc:self.skipTest('No native display: '+str(exc))
        try:
            app=gui.App(root);app.load(['WIFI:T:WPA;S:DEMO;P:sample-secret;;'],[]);root.update();self.assertNotIn('sample-secret',app.payload.get('1.0','end'));self.assertEqual(str(app.copy_button['state']),'disabled')
        finally:root.destroy()

if __name__=='__main__':unittest.main()
