"""Regenerate only synthetic fixture QR images (optional reportlab/Pillow)."""
from pathlib import Path
from reportlab.graphics.barcode import qrencoder as qr
from PIL import Image,ImageDraw

HERE=Path(__file__).parent/'fixtures'
HERE.mkdir(exist_ok=True)

def make(text):
    value=qr.QRCode(None,qr.QRErrorCorrectLevel.M);value.addData(text);value.make()
    count=value.getModuleCount();scale=8;quiet=4
    image=Image.new('L',((count+2*quiet)*scale,)*2,255);draw=ImageDraw.Draw(image)
    for y in range(count):
        for x in range(count):
            if value.isDark(y,x):
                x0=(x+quiet)*scale;y0=(y+quiet)*scale
                draw.rectangle((x0,y0,x0+scale-1,y0+scale-1),fill=0)
    return image

public=make('https://example.test/')
wifi=make('WIFI:T:WPA;S:EXAMPLE-DEMO;P:synthetic-not-real;;')
public.save(HERE/'public-url.png');wifi.save(HERE/'synthetic-wifi.png')
canvas=Image.new('L',(public.width+wifi.width+48,max(public.height,wifi.height)+32),255);canvas.paste(public,(16,16));canvas.paste(wifi,(public.width+32,16));canvas.save(HERE/'multi.png')
Image.new('L',(256,256),255).save(HERE/'blank.png')
