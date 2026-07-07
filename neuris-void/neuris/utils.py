import urllib.parse as url
import html
import unicodedata
import re

collapse_whitespace = [
    '\x09','\x0a','\x0b','\x0c','\x0d','\x1c','\x1d','\x1e','\x1f',
    '\x20','\x85','\xa0','\u1680','\u180e',
    '\u2000','\u2001','\u2002','\u2003','\u2004','\u2005','\u2006',
    '\u2007','\u2008','\u2009','\u200a','\u2028','\u2029',
    '\u202f','\u205f','\u3000',
]

zero_width_remove = ['\u200b','\u200c','\u200d','\ufeff']

encoded_url = "[LT]html[GT]"

def decode_input(stringinput, max_url_passes=5):
    current = stringinput
    for _ in range(max_url_passes):
        decoded_url = url.unquote(current)
        if decoded_url == current:
            break
        current = decoded_url
    current = html.unescape(current)
    return current




def unicode_normalization(stringinput):
    current = unicodedata.normalize("NFKC", stringinput)
    return current

def remove_whitespaces(stringinput):
    collapse_pattern = re.compile('[' + ''.join(re.escape(c) for c in collapse_whitespace) + ']+')
    zero_width_pattern = re.compile('[' + ''.join(re.escape(c) for c in zero_width_remove) + ']')
    stringinput = zero_width_pattern.sub('', stringinput)
    stringinput = collapse_pattern.sub(' ', stringinput)
    return stringinput

def remove_null_bytes(s):
    return s.replace('\x00', '')

def preprocessing_input(stringinput):
    return remove_null_bytes(remove_whitespaces(unicode_normalization(decode_input(stringinput)))).lower()