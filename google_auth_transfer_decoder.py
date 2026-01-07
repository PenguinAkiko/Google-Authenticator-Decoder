"""
Google Authenticator Transfer accounts QR Code Decoder

Usage:
Just run this script
"""

# ============ CONFIG ============
INPUT_IMAGE = "your_qr_image.png"  # Change to your QR code image path
# ================================

import subprocess
import sys

def install_dependencies():
    subprocess.check_call([sys.executable, "-m", "pip", "install", "-q", "pyzbar", "pillow", "qrcode"])
    subprocess.run(["apt-get", "install", "-qq", "-y", "libzbar0"], capture_output=True)

try:
    from pyzbar.pyzbar import decode as decode_qr
    from PIL import Image
    import qrcode
except ImportError:
    install_dependencies()
    from pyzbar.pyzbar import decode as decode_qr
    from PIL import Image
    import qrcode

import base64
import hmac
import struct
import time
import urllib.parse
from google.protobuf.internal.decoder import _DecodeVarint


def decode_protobuf_migration_payload(data: bytes) -> list:
    results = []
    pos = 0
    while pos < len(data):
        tag, pos = _DecodeVarint(data, pos)
        field_number, wire_type = tag >> 3, tag & 0x7
        if field_number == 1 and wire_type == 2:
            length, pos = _DecodeVarint(data, pos)
            otp = parse_otp_parameters(data[pos:pos + length])
            if otp:
                results.append(otp)
            pos += length
        elif wire_type == 0:
            _, pos = _DecodeVarint(data, pos)
        elif wire_type == 2:
            length, pos = _DecodeVarint(data, pos)
            pos += length
    return results


def parse_otp_parameters(data: bytes) -> dict:
    result = {'secret': b'', 'name': '', 'issuer': '', 'type': 2, 'counter': 0}
    pos = 0
    while pos < len(data):
        tag, pos = _DecodeVarint(data, pos)
        field_number, wire_type = tag >> 3, tag & 0x7
        if wire_type == 0:
            value, pos = _DecodeVarint(data, pos)
            if field_number == 6: result['type'] = value
            elif field_number == 7: result['counter'] = value
        elif wire_type == 2:
            length, pos = _DecodeVarint(data, pos)
            value = data[pos:pos + length]
            pos += length
            if field_number == 1: result['secret'] = value
            elif field_number == 2: result['name'] = value.decode('utf-8', errors='replace')
            elif field_number == 3: result['issuer'] = value.decode('utf-8', errors='replace')
    return result


def base32_encode(data: bytes) -> str:
    return base64.b32encode(data).decode('ascii').rstrip('=')


def generate_otpauth_url(otp: dict) -> str:
    otp_type = 'hotp' if otp['type'] == 1 else 'totp'
    secret = base32_encode(otp['secret'])
    url = f"otpauth://{otp_type}/{urllib.parse.quote(otp['name'], safe='')}?secret={secret}"
    if otp['issuer']:
        url += f"&issuer={urllib.parse.quote(otp['issuer'], safe='')}"
    if otp['type'] == 1:
        url += f"&counter={otp['counter']}"
    return url


def print_qr_to_terminal(url: str):
    qr = qrcode.QRCode(version=1, error_correction=qrcode.constants.ERROR_CORRECT_L, box_size=1, border=1)
    qr.add_data(url)
    qr.make(fit=True)
    qr.print_ascii(invert=True)


def generate_totp(secret: bytes) -> str:
    counter = int(time.time()) // 30
    hmac_hash = hmac.new(secret, struct.pack('>Q', counter), 'sha1').digest()
    offset = hmac_hash[-1] & 0x0F
    code = struct.unpack('>I', hmac_hash[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % 1000000).zfill(6)


# ============ MAIN ============
print(f"Reading: {INPUT_IMAGE}")
img = Image.open(INPUT_IMAGE)
decoded = decode_qr(img)
if not decoded:
    raise ValueError("Failed to decode QR code")

qr_data = decoded[0].data.decode('utf-8')
prefix = "otpauth-migration://offline?data="
if not qr_data.startswith(prefix):
    raise ValueError("Invalid Google Authenticator QR code")

data = base64.b64decode(urllib.parse.unquote(qr_data[len(prefix):]))
otp_list = decode_protobuf_migration_payload(data)

print(f"\nFound {len(otp_list)} OTP account(s):\n" + "=" * 50)

for i, otp in enumerate(otp_list):
    url = generate_otpauth_url(otp)
    otp_type = 'HOTP' if otp['type'] == 1 else 'TOTP'
    
    print(f"\n[{i + 1}] {otp['issuer'] or '(No issuer)'} - {otp['name']}")
    print(f"    Secret: {base32_encode(otp['secret'])}")
    print(f"    Type: {otp_type}", end="")
    if otp['type'] == 2:
        print(f"  |  Current code: {generate_totp(otp['secret'])}")
    else:
        print(f"  |  Counter: {otp['counter']}")
    print(f"    URL: {url}\n")
    print_qr_to_terminal(url)
    print("-" * 50)