import math
import re
from collections import Counter
from inputprocess import preprocessing_input


js_features = [
    "alert",
    "confirm",
    "prompt",
    "eval",
    "Function",
    "setTimeout",
    "setInterval",
    "document",
    "window",
    "location",
    "history",
    "navigator",
    "cookie",
    "localStorage",
    "sessionStorage",
    "import(",
    "javascript:",
    "data:",
    "fetch",
    "XMLHttpRequest",
    "WebSocket",
    "postMessage",
    "atob",
    "btoa",
    "decodeURIComponent",
    "encodeURIComponent",
    "String.fromCharCode",
    "open",
    "close",
    "print",
    "setTimeout",
    "setInterval",
    "requestAnimationFrame",
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "document.writeln", 
    "createElement", 
    "appendChild", 
    "execScript",
    "vbscript:", 
    "mocha:", 
    "livescript:", 
    "expression(",
    "onerror=", 
    "throw", 
    "constructor", 
    "__proto__", 
    "prototype",
    "globalThis", 
    "self.", 
    "top.", 
    "parent.", 
    "frames[",
    "new Function", 
    "Function(", 
    "GeneratorFunction",
    "importScripts", 
    "Worker(", 
    "SharedWorker(",
    "toString(", 
    "valueOf(", 
    "Symbol(",
]


html_features = [
    "<",
    ">",
    "</",
    "/>",
    "<!",
    "<!--",
    "-->",
    "&lt;",
    "&gt;",
    "&#",
    "&quot;",
    "&#x",
    "=",
    "\"",
    "'",
    "src=",
    "href=",
    "style=",
    "iframe",
    "img",
    "svg",
    "body",
    "form",
    "input",
    "meta",
    "link",
    "object",
    "embed",
    "script"
]


event_features = [
    "onerror",
    "onload",
    "onclick",
    "onmouseover",
    "onmouseenter",
    "onmouseleave",
    "onmousemove",
    "onmousedown",
    "onmouseup",
    "onfocus",
    "onblur",
    "oninput",
    "onchange",
    "onsubmit",
    "onreset",
    "onkeydown",
    "onkeyup",
    "onkeypress",
    "ondblclick",
    "oncontextmenu",
    "ondrag",
    "ondrop",
    "onwheel",
    "ontouchstart",
    "ontouchend",
    "ontouchmove",
    "onanimationstart",
    "onanimationend",
    "ontransitionend"
]

sql_features = [
    "select",
    "union",
    "insert",
    "update",
    "delete",
    "drop",
    "alter",
    "create",
    "from",
    "where",
    "order by",
    "group by",
    "having",
    "or 1=1",
    "and 1=1",
    "' or",
    "\" or",
    "--",
    "#",
    "/*",
    "*/",
    "sleep(",
    "benchmark(",
    "waitfor delay",
    "xp_cmdshell",
    "information_schema",
    "@@version",
    " or ", 
    " and ", 
    "or id", 
    "id>", 
    "id<", 
    "id=",
    "1=1", 
    "1=2", 
    "true", 
    "false", 
    "case when",
    "convert(", 
    "cast(", 
    "concat(", 
    "substring(", 
    "substr(",
    "load_file(", 
    "into outfile", 
    "into dumpfile",
    "extractvalue(", 
    "updatexml(", 
    "exec(", 
    "execute(",
    "declare @", 
    "sp_executesql", 
    "@@hostname",
    "@@datadir",
    "pg_sleep(", 
    "dbms_pipe.receive_message", 
    "utl_inaddr",
    "group_concat(", 
    "having 1=1", 
    "order by 1"
]

path_traversal_features = [
    "../",
    "..\\",
    "..%2f",
    "..%5c",
    "%2e/",
    ".%2e",
    "%252e",   
    "%2e%2e",
    "%2e%2f",
    "%2e%5c",
    "....//", "..././", "..;/", "%c0%af", "%c1%9c",  
    "/var/log", "/var/www", "/root/.ssh", "/home/",
    "web.config", "wp-config.php", ".env", ".git/config",
    "/proc/self/environ", "/proc/self/cmdline", "/proc/net",
    "\\windows\\", "\\system32\\", "\\drivers\\etc\\hosts",
    "programdata", "appdata", "%appdata%", "%temp%",
    "sam", "ntds.dit", "security", "software",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/hosts",
    "/proc/self",
    "/proc/version",
    "windows",
    "system32",
    "system",
    "drivers",
    "%c0%ae", "%c0%af", "%c1%9c", "%c1%pc",
    "%e0%80%ae", "%e0%80%af",
    "boot.ini",
    "win.ini",
    "hosts",

    "c:\\",
    "d:\\",

    "file://",
    "php://",
    "zip://",
    "phar://",
    "expect://"
]

command_injection_features = [
    ";",
    "&&",
    "||",
    "|",
    "&",
    "\n", "\r\n",
    "$(",
    "${",
    "`",
    "reverse shell", "/dev/tcp/", "mkfifo", "socat",
    "python3", "python2", "ruby", "node", "lua",
    "certutil", "bitsadmin", "mshta", "rundll32",  # Windows LOLBins
    "wmic", "regsvr32", "installutil", "msbuild",
    "base64 -d", "base64 --decode", "xxd", "openssl enc",
    "tftp", "ftp", "scp", "rsync", "ssh ",
    "history -c", "unset histfile", "kill -9",
    "0<&", ">&", "2>&1", "/tmp/", "chattr",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
    "bash",
    "sh",
    "zsh",

    "whoami",
    "id",
    "hostname",
    "uname",
    "pwd",
    "dir",
    "ls",
    "cat",
    "type",
    "echo",

    "wget",
    "curl",
    "nc",
    "netcat",
    "python",
    "perl",
    "php",

    "/bin/sh",
    "/bin/bash",
    "/bin/zsh",

    "chmod",
    "chown",
    "sudo",
    "su",

    "rm",
    "del",
    "copy",
    "move",

    "ping",
    "nslookup",
    "dig",
    "traceroute",

    "sleep(",
    "timeout",

    "%comspec%",
    "%systemroot%",
    "%windir%"
]

CI_WORD_BOUNDARY_FEATURES = {
    "rm",
    "id",
    "ls",
    "cat",
    "sh",
    "dir",
    "su",
    "nc",
    "cmd",
    "pwd",
    "del",
    "dig",
    "zsh",
    "php",
}

SQL_WORD_BOUNDARY_PATTERNS = {
    "' or": r"'\s*\bor\b",
    "\" or": r"\"\s*\bor\b",
    " or ": r"\bor\b",
    " and ": r"\band\b",
    "or id": r"\bor\b\s+\bid\b",
    "id>": r"\bid\s*>",
    "id<": r"\bid\s*<",
    "id=": r"\bid\s*=",
}

JS_COMPACT_FEATURES = {
    "javascript:",
    "vbscript:",
    "mocha:",
    "livescript:",
    "data:",
    "expression(",
}


def contains_whole_word(text, word):
    return re.search(r"\b" + re.escape(word) + r"\b", text) is not None





def calculate_entropy(s):
    if len(s) == 0:
        return 0.0
    freq = Counter(s)
    lenght = len(s)
    entropy = 0.0
    for count in freq.values():
        p = count / lenght
        entropy -= p * math.log2(p)
    return entropy


def js_features_calculator(clientinput):
    js_feature = 0
    lowered = clientinput.lower()
    compact_lowered = re.sub(r"\s+", "", lowered)
    for jfs in js_features:
        js = jfs.lower()
        if lowered.count(js) > 0:
            js_feature += 1
        elif js in JS_COMPACT_FEATURES and compact_lowered.count(js) > 0:
            js_feature += 1
    return js_feature
   
def html_features_calculator(clientinput):
    html_feature = 0
    for htmls in html_features:
        counts = clientinput.count(htmls.lower())
        if counts > 0:
            html_feature += 1
    return html_feature


def event_features_calculator(clientinput):
    event_feature = 0
    for es in event_features:
        counts = clientinput.lower().count(es)
        if counts > 0:
            event_feature += 1
    return event_feature

def sql_features_calculator(clientinput):
    sql_feature = 0
    lowered = clientinput.lower()
    for sqls in sql_features:
        if sqls in SQL_WORD_BOUNDARY_PATTERNS:
            matched = re.search(SQL_WORD_BOUNDARY_PATTERNS[sqls], lowered) is not None
        else:
            matched = lowered.count(sqls) > 0
        if matched:
            sql_feature += 1
    return sql_feature

def path_features_calculator(clientinput, rawinput=None):
    path_feature = 0
    inputs_to_check = [clientinput.lower()]
    if rawinput is not None:
        raw_lowered = rawinput.lower()
        if raw_lowered not in inputs_to_check:
            inputs_to_check.append(raw_lowered)
    for paths in path_traversal_features:
        if any(candidate.count(paths.lower()) > 0 for candidate in inputs_to_check):
            path_feature += 1
    return path_feature

def CI_features_calculator(clientinput):
    ci_feature = 0
    lowered = clientinput.lower()
    for ci in command_injection_features:
        if ci in CI_WORD_BOUNDARY_FEATURES:
            matched = contains_whole_word(lowered, ci)
        else:
            matched = lowered.count(ci) > 0
        if matched:
            ci_feature += 1
    return ci_feature

def base64_density(s):
    if len(s) == 0:
        return 0.0
    base64_alphabet = set(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "abcdefghijklmnopqrstuvwxyz"
        "0123456789+/="
    )
    count = sum(1 for c in s if c in base64_alphabet)
    return count/len(s)

def case_mix_ratio(s):
    alpha_chars = [c for c in s if c.isalpha()]
    if len(alpha_chars) == 0:
        return 0.0
    upper_count = sum(1 for c in alpha_chars if c.isupper())
    return upper_count / len(alpha_chars)

def case_switch_ratio(s):
    alpha_chars = [c for c in s if c.isalpha()]
    if len(alpha_chars) < 2:
        return 0.0
    switches = 0
    for i in range(1, len(alpha_chars)):
        if alpha_chars[i].isupper() != alpha_chars[i-1].isupper():
            switches += 1
    return switches / (len(alpha_chars) - 1)

def symbol_ratio(s):
    if len(s) == 0:
        return 0.0
    symbol_count = sum(1 for c in s if not c.isalnum() and not c.isspace())
    return symbol_count / len(s)


def nn_input_gen(stringinput):
    raw_stringinput = stringinput
    base64_densityV = base64_density(stringinput)
    case_mix_ratioV = case_mix_ratio(stringinput)
    case_switch_ratioV = case_switch_ratio(stringinput)
    symbol_ratioV = symbol_ratio(stringinput)
    stringinput = preprocessing_input(stringinput)
    js_feature = js_features_calculator(stringinput)
    html_feature = html_features_calculator(stringinput)
    event_feature = event_features_calculator(stringinput)
    sql_feature = sql_features_calculator(stringinput)
    path_feature = path_features_calculator(stringinput, raw_stringinput)
    CI_feature = CI_features_calculator(stringinput)
    entropy = calculate_entropy(stringinput)
    return [js_feature,
             html_feature,
               event_feature,
                 sql_feature,
                   path_feature,
                     CI_feature,
                       base64_densityV,
                         case_mix_ratioV,
                          case_switch_ratioV,
                           symbol_ratioV,
                            entropy]
