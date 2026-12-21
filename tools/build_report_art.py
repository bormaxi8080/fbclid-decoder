"""Rebuild the inline CLI artwork. Development only: Pillow, Node + @napi-rs/canvas.
Usage: python3 tools/build_report_art.py /path/to/dejavu/ttf
"""
import base64
import io
from pathlib import Path
import struct
import subprocess
import sys
import zlib

from PIL import Image, ImageFont


def artwork(fonts):
    # Rasterize the repository's own vector lockup at the web report scale.
    png = subprocess.check_output(['node', '-e', """
        const {createCanvas,loadImage}=require('@napi-rs/canvas');
        const canvas=createCanvas(288,60), ctx=canvas.getContext('2d');
        ctx.fillStyle='#101719';
        ctx.fillRect(0,0,288,60);
        loadImage('site/assets/lockup-on-dark.svg').then(image=>{
            ctx.drawImage(image,0,0,288,60);
            process.stdout.write(canvas.toBuffer('image/png'));
        });
    """])
    data = bytearray(Image.open(io.BytesIO(png)).convert('RGB').tobytes())
    alphabet = (' 0123456789/.:·—' + ''.join(map(chr, range(65, 91))) +
                ''.join(map(chr, range(97, 123))) + ''.join(map(chr, range(1040, 1104))) + 'Ёё')
    for size, style in [(24, '-Bold'), (27, ''), (44, '-Bold'), (60, '-Bold')]:
        font = ImageFont.truetype(str(fonts / ('DejaVuSans' + style + '.ttf')), size)
        # Only titles, values and counts use the two large sizes.
        chars = {44: 'Facebook Instagram Modern Legacy Partial Error Yes No '
                     'Современный Старый Частичный Ошибка Да Нет Invalid input входных данных —0123456789',
                 60: 'Разбор FBCLID Decoder Да Нет Yes No Error Ошибка —0123456789'}.get(size, alphabet)
        for char in sorted(set(chars)):
            mask, (left, top) = font.getmask2(char, mode='L', anchor='ls')
            data.extend(struct.pack('>BHbbBBB', size, ord(char), left, top,
                                    *mask.size, round(font.getlength(char))))
            data.extend(bytes(mask))
    return base64.b85encode(zlib.compress(data, 9)).decode('ascii')


if __name__ == '__main__':
    script = Path('fbclid_decoder_en.py')
    source = script.read_text(encoding='utf-8')
    start = source.index('REPORT_ART = (') + len('REPORT_ART = (')
    end = source.index('\n)', start)
    data = artwork(Path(sys.argv[1]))
    lines = ''.join("\n    b'" + data[i:i+96] + "'" for i in range(0, len(data), 96))
    script.write_text(source[:start] + lines + source[end:], encoding='utf-8')
