#!/usr/bin/env python3
"""Local QR payload inspector. No DNS, HTTP requests, or automatic URL opens."""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import threading
import time
import unicodedata
from urllib.parse import urlsplit, unquote

VERSION='0.1.0'
MAX_FILE=24*1024*1024
MAX_PIXELS=16_777_216
MAX_PAYLOAD=32_768
MAX_CODES=16
SECRET_PATTERNS=re.compile(r'(?i)(?:password\s*[:=]|passwd\s*[:=]|api[_-]?key\s*[:=]|token\s*[:=]|secret\s*[:=]|(?:private|secret)\s+key|-----BEGIN [^-]+-----|bearer\s+\S+)')
HOST_SECRET=re.compile(r'(?i)(?:\b(?:password|passwd|api[_-]?key|token|secret|auth|session)[=_-][^./:]+|gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{12,}|glpat-[A-Za-z0-9_-]{12,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{12,})')
PAYMENTS={'bitcoin','ethereum','lightning','upi','payto','paypal','monero','litecoin','solana','ton','web+pay'}
CONTACTS={'mailto','tel','sms','smsto','mms','facetime','sip','sips'}
AUTH={'otpauth','otpauth-migration','webauthn','fido','fido2'}
SCHEME_RE=re.compile(r'^([A-Za-z][A-Za-z0-9+.-]*):')

class DecodeError(Exception): pass
class DecodeCancelled(Exception): pass


def printable(value: str) -> str:
    """Prevent terminal control sequences, bidi overrides and invisible formatting in displays."""
    return ''.join(ch if not unicodedata.category(ch).startswith('C') else
                   (f'\\u{ord(ch):04x}' if ord(ch)<=0xffff else f'\\U{ord(ch):08x}') for ch in value)


def controls(value: str) -> bool:
    return any(unicodedata.category(ch).startswith('C') for ch in value)


@dataclass
class Inspection:
    kind: str
    summary: str
    fields: list[tuple[str,str]]=field(default_factory=list)
    warnings: list[str]=field(default_factory=list)
    hidden: bool=True
    copy_allowed: bool=False
    raw: str=field(default='',repr=False)

    def as_dict(self,reveal=False):
        data={'kind':self.kind,'summary':self.summary,'fields':dict(self.fields),'warnings':self.warnings,
              'payload_hidden':self.hidden and not reveal,'copy_allowed':self.copy_allowed,
              'payload_length':len(self.raw)}
        data['payload']=printable(self.raw) if reveal or not self.hidden else None
        return data


def inspect_url(value: str) -> Inspection:
    out=Inspection('Web URL','Web address structure',raw=value)
    if controls(value):out.warnings.append('Control or invisible Unicode characters are present; shown escaped.')
    if value != value.strip():out.warnings.append('Leading/trailing whitespace may affect how a scanner interprets the URL.')
    if '\\' in value:out.warnings.append('Backslashes in a URL can be interpreted differently by software.')
    try:
        parsed=urlsplit(value)
        host=parsed.hostname
        port=parsed.port
    except (ValueError,UnicodeError):
        out.warnings.append('Malformed or ambiguous URL; no automatic fix or opening.');return out
    out.fields.append(('Scheme',parsed.scheme or '(none)'))
    if parsed.scheme.casefold()=='http':out.warnings.append('HTTP does not encrypt the transport connection.')
    if not parsed.scheme:out.warnings.append('Protocol-relative URL: the eventual scheme depends on where it is opened.')
    if not host:
        out.warnings.append('No valid host was found.');return out
    secret_host=bool(SECRET_PATTERNS.search(unquote(host)) or HOST_SECRET.search(unquote(host)))
    if secret_host:
        out.fields.append(('Host','hidden — recognized credential-like marker'))
        out.warnings.append('Host contains a credential-like marker; raw hostname and payload hidden.')
    else:
        out.fields.append(('Host',printable(host)))
    if port is not None:out.fields.append(('Port',str(port)))
    if port is not None and (parsed.scheme,port) not in {('http',80),('https',443)}:
        out.warnings.append('Non-default port; verify that it is expected.')
    if parsed.username is not None or parsed.password is not None:
        out.fields.append(('User information','present — hidden'))
        out.warnings.append('URL contains userinfo before @. The host shown above is the actual parsed destination.')
    if '%' in host:out.warnings.append('Percent-encoded or zone-qualified host; interpretation may vary.')
    try:
        ip=ipaddress.ip_address(host.split('%',1)[0])
    except ValueError:
        ip=None
    if ip is not None:
        out.fields.append(('Address type',f'IPv{ip.version} literal'))
        out.warnings.append('IP literal instead of a named host.')
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            out.warnings.append('Private/local address; reachability and identity are not checked.')
    elif re.fullmatch(r'(?i)(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*',host):
        out.warnings.append('Numeric-looking host may be interpreted as an IP address by some browsers.')
    elif host.casefold()=='localhost' or host.casefold().endswith(('.localhost','.local')) or '.' not in host.rstrip('.'):
        out.warnings.append('Local or single-label host; not verified.')
    if not secret_host and ('xn--' in host.casefold() or any(ord(c)>127 for c in host)):
        out.warnings.append('Internationalized host (Unicode/punycode). Similar-looking letters may be confusing.')
        try:
            ascii_host=host.encode('idna').decode('ascii')
            unicode_host=ascii_host.encode('ascii').decode('idna')
            out.fields.extend([('IDNA representation',printable(ascii_host)),('Unicode representation',printable(unicode_host))])
        except UnicodeError:out.warnings.append('Host could not be converted with Python IDNA rules.')
    elif not secret_host and ip is None and not re.fullmatch(r'[A-Za-z0-9.-]+',host):out.warnings.append('Host contains unusual characters.')
    if parsed.path not in ('','/'):
        out.fields.append(('Path','hidden by default ('+str(len([x for x in parsed.path.split('/') if x]))+' segment(s))'))
    else:out.fields.append(('Path','root'))
    if parsed.query:
        out.fields.append(('Query',f'hidden ({len(parsed.query.split("&"))} field(s))'))
        out.warnings.append('Query values can contain login or tracking tokens; not displayed by default.')
    if parsed.fragment:
        out.fields.append(('Fragment','hidden'))
        out.warnings.append('Fragment can contain private tokens or state; not displayed by default.')
    # Only trivial root URLs are safe to display/copy automatically in this UI. No claim of safety.
    # Limit automatic disclosure to ordinary DNS labels or literal IPs; never
    # automatically reveal a recognized secret marker or unusual authority.
    normal_host=(ip is not None or all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?',label)
                                        for label in host.rstrip('.').split('.')))
    minimal=(normal_host and not secret_host and not SECRET_PATTERNS.search(value) and parsed.scheme in {'http','https'} and parsed.netloc and parsed.path in ('','/') and
             not parsed.query and not parsed.fragment and '?' not in value and '#' not in value and
             parsed.username is None and parsed.password is None and not controls(value) and
             value==value.strip() and '\\' not in value and '%' not in host)
    if minimal:
        out.hidden=False;out.copy_allowed=True
    else:
        out.summary='Web address structure — full payload hidden'
    if not out.warnings:
        out.warnings.append('No listed structural warning. This does not establish trust or safety.')
    return out


def inspect(value: str) -> Inspection:
    if not isinstance(value,str):raise ValueError('Payload must be Unicode text.')
    if len(value)>MAX_PAYLOAD:raise ValueError('QR payload exceeds inspection limit.')
    stripped=value.strip(); lower=stripped.lower()
    base=Inspection('Text','Unclassified text — hidden until explicitly revealed',raw=value)
    if lower.startswith('wifi:'):
        base.kind='Wi-Fi credentials';base.summary='Wi-Fi configuration detected; network name and password hidden.'
        base.warnings=['Do not share this QR payload; it may grant access to a network.'];return base
    if lower.startswith(('begin:vcard','mecard:','begin:vevent','begin:vcalendar','bizcard:')):
        base.kind='Contact/calendar';base.summary='Personal information hidden.';return base
    match=SCHEME_RE.match(stripped);scheme=match.group(1).lower() if match else ''
    if scheme in AUTH:
        base.kind='Authenticator / login';base.summary='Secret authentication payload hidden. Do not copy or share.';return base
    if scheme in PAYMENTS:
        base.kind='Payment request';base.summary='Payment destination and parameters hidden.';base.warnings=['No payment or transaction is initiated. Verify details independently.'];return base
    if scheme in CONTACTS:
        base.kind='Contact action';base.summary='Address, telephone number or message data hidden.';return base
    if scheme in ('http','https') or stripped.startswith('//'):
        return inspect_url(value)
    if SECRET_PATTERNS.search(value):
        base.kind='Possible secret';base.summary='Possible secret or credential detected; contents hidden.';return base
    if scheme:
        base.kind='Other URI / app action';base.summary='Non-web URI hidden; scheme is '+printable(scheme)+'.'
        base.warnings=['Custom links may launch applications; QRInspect never invokes them.'];return base
    if controls(value):base.warnings.append('Control or invisible Unicode characters will be escaped if revealed.')
    base.warnings.append('Arbitrary QR text may contain secrets even when no pattern matches.')
    # Allowed only following a separate explicit reveal action; never read clipboard automatically.
    base.copy_allowed=not controls(value)
    return base


def _worker(path: Path) -> dict:
    # Apply before importing OpenCV. A separate bounded worker isolates decoder crashes/timeouts.
    os.environ['OPENCV_IO_MAX_IMAGE_PIXELS']=str(MAX_PIXELS)
    try:
        import cv2
        import numpy as np
    except (ImportError,OSError) as exc:
        raise DecodeError('Image decoding requires OpenCV: install requirements-decode.txt.') from exc
    before=path.stat()
    if not stat.S_ISREG(before.st_mode) or before.st_size<=0 or before.st_size>MAX_FILE:
        raise DecodeError('Select a regular image file up to 24 MiB.')
    with path.open('rb') as f:raw=f.read(MAX_FILE+1)
    if len(raw)>MAX_FILE:raise DecodeError('Image exceeds 24 MiB.')
    try:
        image=cv2.imdecode(np.frombuffer(raw,dtype=np.uint8),cv2.IMREAD_GRAYSCALE)
    except cv2.error as exc:raise DecodeError('Image cannot be decoded within the pixel limit.') from exc
    if image is None or image.ndim!=2:raise DecodeError('Unsupported or damaged image.')
    h,w=image.shape
    if h*w>MAX_PIXELS:raise DecodeError('Image exceeds 16,777,216 pixels.')
    texts=[];warnings=[]
    partial=False;geometry=False;failed_attempt=False
    # Some detector versions recognize a code at one module size but not another.
    # Retry bounded downscales and collect distinct payload values, never physical-code counts.
    scales=[1.0,0.5,0.25]
    if max(h,w)<256 and h*w*4<=MAX_PIXELS:scales.append(2.0)
    for scale in scales:
        if min(h,w)*scale<24:continue
        variant=image if scale==1.0 else cv2.resize(image,None,fx=scale,fy=scale,interpolation=cv2.INTER_NEAREST)
        detector=cv2.QRCodeDetector()
        try:
            result=detector.detectAndDecodeMulti(variant)
            if result[0]:
                for value in result[1]:
                    if isinstance(value,str) and value and value not in texts:texts.append(value)
                    elif not value:partial=True
            if not result[0] or not any(result[1]):
                text,points,_=detector.detectAndDecode(variant)
                if text and text not in texts:texts.append(text)
                elif points is not None and not text:geometry=True
        except (cv2.error,UnicodeError):failed_attempt=True
        if len(texts)>=MAX_CODES:break
    if partial:warnings.append('At least one detection attempt found an undecodable QR.')
    if geometry and not texts:warnings.append('QR-like geometry found, but payload not decoded.')
    if failed_attempt:warnings.append('Some decoder attempts failed; payload may be damaged or non-UTF-8.')
    if len(texts)>MAX_CODES:warnings.append(f'Only first {MAX_CODES} QR values returned.');texts=texts[:MAX_CODES]
    if any(len(x)>MAX_PAYLOAD for x in texts):
        warnings.append('Some over-limit QR payloads were omitted.');texts=[x for x in texts if len(x)<=MAX_PAYLOAD]
    if not texts:warnings.append('No valid nonempty text QR decoded. This is not proof the image contains no QR.')
    return {'payloads':texts,'warnings':warnings,'image_dimensions':[w,h]}


def decode_image(path:Path,cancel:threading.Event|None=None,timeout:float=15.0) -> dict:
    if path.suffix.casefold() not in {'.png','.jpg','.jpeg','.bmp','.webp','.tif','.tiff'}:
        raise DecodeError('Choose a supported image: PNG, JPG, BMP, WebP or TIFF.')
    if not path.is_file():raise DecodeError('Selected image is not a regular file.')
    if path.stat().st_size>MAX_FILE:raise DecodeError('Image exceeds 24 MiB.')
    if cancel is not None and cancel.is_set():raise DecodeCancelled('Cancelled')
    cmd=[sys.executable,str(Path(__file__).resolve()),'--_decode-worker',str(path.resolve())]
    flags=getattr(subprocess,'CREATE_NO_WINDOW',0) if os.name=='nt' else 0
    try:proc=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,creationflags=flags)
    except OSError as exc:raise DecodeError('Could not launch local decoder.') from exc
    deadline=time.monotonic()+timeout
    try:
        while True:
            if cancel is not None and cancel.is_set():raise DecodeCancelled('Cancelled')
            remaining=deadline-time.monotonic()
            if remaining<=0:raise DecodeError('Image decoding timed out.')
            try:
                output,_=proc.communicate(timeout=min(.1,remaining));break
            except subprocess.TimeoutExpired:pass
        if len(output)>MAX_CODES*MAX_PAYLOAD*12:
            raise DecodeError('Decoder output exceeded the inspection limit.')
        try:data=json.loads(output.decode('utf-8'))
        except (UnicodeError,json.JSONDecodeError) as exc:raise DecodeError('Local image decoder did not return valid data.') from exc
        if proc.returncode or 'error' in data:raise DecodeError(str(data.get('error','Local decoder failed.')))
        if not isinstance(data.get('payloads'),list) or any(not isinstance(x,str) or len(x)>MAX_PAYLOAD for x in data['payloads']):
            raise DecodeError('Invalid decoder result.')
        return data
    finally:
        if proc.poll() is None:proc.kill()
        proc.wait()


def main(argv=None):
    argv=list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0]=='--_decode-worker':
        if len(argv)!=2:return 2
        try:
            result=_worker(Path(argv[1]));print(json.dumps(result,ensure_ascii=True));return 0
        except (DecodeError,OSError,ValueError) as exc:
            print(json.dumps({'error':str(exc)},ensure_ascii=True));return 2
    if hasattr(sys.stdout,'reconfigure'):sys.stdout.reconfigure(errors='replace')
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--version',action='version',version=VERSION)
    sources=p.add_mutually_exclusive_group(required=True);sources.add_argument('--image',type=Path);sources.add_argument('--stdin',action='store_true',help='Read payload from stdin (not shell history)');sources.add_argument('--text',help='Inspect public demo text only; avoid secrets in command history')
    p.add_argument('--reveal',action='store_true',help='Explicitly reveal payload to stdout; may expose secrets to your terminal or file redirection')
    p.add_argument('--json',action='store_true',help='Produce a local JSON result on stdout, redacted by default')
    args=p.parse_args(argv)
    try:
        if args.image:
            data=decode_image(args.image);values=data['payloads'];warnings=data['warnings']
        elif args.stdin:
            value=sys.stdin.read(MAX_PAYLOAD+1)
            if len(value)>MAX_PAYLOAD:raise ValueError('Payload too long.')
            values=[value];warnings=[]
        else:values=[args.text];warnings=[]
        reports=[inspect(x).as_dict(args.reveal) for x in values]
        if args.reveal:print('Warning: raw QR content may contain secrets. Output is local but may be recorded.',file=sys.stderr)
        if args.json:print(json.dumps({'version':VERSION,'results':reports,'decode_warnings':warnings},ensure_ascii=True,indent=2))
        else:
            for i,r in enumerate(reports,1):
                print(f'QR {i}: {r["kind"]}');print(r['summary'])
                for key,value in r['fields'].items():print(f'  {key}: {value}')
                for warning in r['warnings']:print('  Note: '+warning)
                print('  Payload: '+(r['payload'] if r['payload'] is not None else '[hidden]'))
            for warning in warnings:print('Decode note: '+warning)
            print('Structural inspection only. No link opened or reputation checked.')
        return 0 if reports else 1
    except (DecodeError,ValueError,OSError) as exc:print('QRInspect: '+str(exc),file=sys.stderr);return 2
    except KeyboardInterrupt:return 130

if __name__=='__main__':raise SystemExit(main())
