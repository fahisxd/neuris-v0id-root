#!/usr/bin/env python3
import argparse
import curses
import json
import os
import sys
from pathlib import Path

import Training as model_module
from feature_extraction import nn_input_gen
from inputprocess import preprocessing_input


PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_MODEL_DIR = PROJECT_ROOT / "model_parameters"

FEATURE_NAMES = [
    "js_features",
    "html_features",
    "event_features",
    "sql_features",
    "path_traversal_features",
    "command_injection_features",
    "base64_density",
    "case_mix_ratio",
    "case_switch_ratio",
    "symbol_ratio",
    "entropy",
]

FEATURE_LABELS = {
    "js_features": "JavaScript indicators",
    "html_features": "HTML markers",
    "event_features": "Browser event handlers",
    "sql_features": "SQL injection indicators",
    "path_traversal_features": "Path traversal indicators",
    "command_injection_features": "Command injection indicators",
    "base64_density": "Base64-like density",
    "case_mix_ratio": "Mixed-case ratio",
    "case_switch_ratio": "Case switching ratio",
    "symbol_ratio": "Symbol density",
    "entropy": "Entropy",
}

FEATURE_SHORT_LABELS = {
    "js_features": "js",
    "html_features": "html",
    "event_features": "events",
    "sql_features": "sql",
    "path_traversal_features": "path",
    "command_injection_features": "cmd",
    "base64_density": "b64",
    "case_mix_ratio": "case",
    "case_switch_ratio": "switch",
    "symbol_ratio": "sym",
    "entropy": "entropy",
}

BLACKHOLE_ART = [
    "⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⠀⢠⢀⡐⢄⢢⡐⢢⢁⠂⠄⠠⢀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀",
    "⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⠀⠀⠀⠀⠀⠀⡄⣌⠰⣘⣆⢧⡜⣮⣱⣎⠷⣌⡞⣌⡒⠤⣈⠠⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀",
    "⠀⠀⠀⠀⠀⠀⠀⠀⠀⠒⠊⠀⠀⠀⠀⢀⠢⠱⡜⣞⣳⠝⣘⣭⣼⣾⣷⣶⣶⣮⣬⣥⣙⠲⢡⢂⠡⢀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀",
    "⠀⠀⠀⠀⠀⠀⠀⠃⠀⠀⠀⠀⠀⠀⢀⠢⣑⢣⠝⣪⣵⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣶⣯⣻⢦⣍⠢⢅⢂⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀",
    "⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⠀⠀⢆⡱⠌⣡⢞⣵⣿⣿⣿⠿⠛⠛⠉⠉⠛⠛⠿⢷⣽⣻⣦⣎⢳⣌⠆⡱⢀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀",
    "⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⠂⠠⠌⢢⢃⡾⣱⣿⢿⡾⠋⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠉⢻⣏⠻⣷⣬⡳⣤⡂⠜⢠⡀⣀⠀⠀⡀⠀⠀⠀⠀⠀⠀",
    "⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠠⢀⠂⣌⢃⡾⢡⣿⢣⡏⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢹⡇⡊⣿⣿⣾⣽⣛⠶⣶⣬⣭⣥⣙⣚⢷⣶⠦⡤⢀",
    "⠀⠀⠀⠀⠀⠀⠀⠀⠀⠠⢁⠂⠰⡌⡼⠡⣼⢃⡿⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢻⣿⣿⣿⣿⣿⣿⣿⣿⣾⡿⠿⣛⣯⡴⢏⠳⠁⠀",
    "⠀⠀⠀⠀⠀⠀⠀⠀⠠⠑⡌⠀⣉⣾⣩⣼⣿⣾⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣀⣀⣠⣤⣤⣿⣿⣿⣿⡿⢛⣛⣯⣭⠶⣞⠻⣉⠒⠀⠂⠀⠀⠀",
    "⠀⠀⠀⠀⠀⠀⢀⣀⡶⢝⣢⣾⣿⣼⣿⣿⣿⣿⣿⣀⣼⣀⣀⣀⣤⣴⣶⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⠿⣿⠿⡛⠏⠍⠂⠁⢠⠁⠀⠀⠀⠀⠀⠀⠀",
    "⠀⠠⢀⢥⣰⣾⣿⣯⣶⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠟⣽⠟⣿⠐⠨⠑⡀⠈⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀",
    "⡐⢢⣟⣾⣿⣿⣟⣛⣿⣿⣿⣿⢿⣝⠻⠿⢿⣯⣛⢿⣿⣿⣿⡛⠻⠿⣛⠻⠛⡛⠩⢁⣴⡾⢃⣾⠇⢀⠡⠂⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀",
    "⠈⠁⠊⠙⠉⠩⠌⠉⠢⠉⠐⠈⠂⠈⠁⠉⠂⠐⠉⣻⣷⣭⠛⠿⣶⣦⣤⣤⣴⣴⡾⠟⣫⣾⣿⡏⠀⠂⠐⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀",
    "⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠙⢻⢿⢶⣤⣬⣉⣉⣭⣤⣴⣿⣿⡿⠃⠄⡈⠁⠈⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀",
    "⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠁⠘⢊⠳⠭⡽⣿⠿⠿⠟⠛⠉⠀⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀",
    "⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠀⠁⠈⠐⠀⠘⠀⠈⠀⠈⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀",
]

HELP_LINES = [
    "/help              show commands",
    "/details           toggle detailed scan view",
    "/features <text>   inspect extracted features",
    "/clean <text>      normalize and decode text",
    "/exit              leave the screen",
]

CORE_LINES = [
    "URL/HTML decode + NFKC normalize",
    "11 compact payload features",
    "16 hidden neurons",
    "5 outputs: SAFE/XSS/SQLI/PATH/CI",
]

class Theme:
    def __init__(self, enabled=True):
        self.enabled = enabled

    def color(self, code, text):
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def purple(self, text):
        return self.color("35", text)

    def bright_purple(self, text):
        return self.color("95", text)

    def dim(self, text):
        return self.color("2", text)

    def bold(self, text):
        return self.color("1", text)

    def green(self, text):
        return self.color("32", text)

    def yellow(self, text):
        return self.color("33", text)

    def red(self, text):
        return self.color("31", text)


class NeurisRuntime:
    def __init__(self, model_dir):
        self.model_dir = Path(model_dir).expanduser().resolve()
        model_module.MODEL_DIR = self.model_dir
        self.hidden_weights, self.output_weights = model_module.load_model()

    def scan(self, text):
        features = nn_input_gen(text)
        hidden_outputs = [
            model_module.forward(features, self.hidden_weights[i])
            for i in range(model_module.NUM_HIDDEN)
        ]
        scores = [
            model_module.forward(hidden_outputs, self.output_weights[i])
            for i in range(model_module.NUM_OUTPUTS)
        ]
        best_index = max(range(len(scores)), key=lambda i: scores[i])
        labels = {
            index: label
            for label, index in model_module.LABEL_MAP.items()
        }
        prediction = labels[best_index]
        scores_by_label = {
            label: scores[index]
            for label, index in model_module.LABEL_MAP.items()
        }
        return {
            "prediction": prediction,
            "confidence": scores_by_label[prediction],
            "scores": scores_by_label,
            "features": dict(zip(FEATURE_NAMES, features)),
            "preprocessed": preprocessing_input(text),
        }


def color_enabled(args):
    if args.no_color:
        return False
    return sys.stdout.isatty()


def read_text_arg(args):
    if args.stdin or args.text == "-":
        return sys.stdin.read()

    if args.text is None:
        raise ValueError("missing input text; pass text as an argument or use --stdin")

    return args.text


def feature_payload(text):
    return dict(zip(FEATURE_NAMES, nn_input_gen(text)))


def confidence_bar(value, width=24):
    filled = max(0, min(width, round(value * width)))
    return "█" * filled + "░" * (width - filled)


def compact_feature_value(value):
    if isinstance(value, float):
        return f"{value:.3f}"
    return str(value)


def threat_color(theme, label, text=None):
    rendered = label if text is None else text
    if label == "SAFE":
        return theme.green(rendered)
    if label in {"XSS", "SQLI"}:
        return theme.red(rendered)
    return theme.yellow(rendered)


def top_reasons(features, limit=4):
    active = []
    for name in FEATURE_NAMES:
        value = features[name]
        if isinstance(value, float):
            if value <= 0.05:
                continue
            rendered = f"{value:.3f}"
        else:
            if value <= 0:
                continue
            rendered = str(value)
        active.append((name, rendered))
    return active[:limit]


def print_banner(theme):
    art_width = max(len(line) for line in BLACKHOLE_ART)
    line = "━" * art_width
    print(theme.purple(f"┏{line}┓"))
    for art_line in BLACKHOLE_ART:
        print(theme.purple("❙") + theme.bright_purple(art_line) + theme.purple("❙"))
    print(theme.purple("❙") + " Neuris blackhole scanner".center(art_width) + theme.purple("❙"))
    print(theme.purple(f"┗{line}┛"))
    print(theme.dim("Type a payload to scan. Use /help for commands, /exit to leave."))


def print_scan(result, theme, details=False):
    label = result["prediction"]
    confidence = result["confidence"]
    print()
    print(theme.purple("Result"))
    print(f"  Prediction : {threat_color(theme, label)}")
    print(f"  Confidence : {confidence * 100:.2f}% [{confidence_bar(confidence)}]")
    print("  Scores")
    for output_label, score in result["scores"].items():
        padded_label = f"{output_label:<18}"
        colored_label = threat_color(theme, output_label, padded_label)
        print(f"    {colored_label} {score:.4f}")

    reasons = top_reasons(result["features"])
    if reasons:
        print("  Signals")
        for name, value in reasons:
            print(f"    - {FEATURE_LABELS[name]}: {value}")

    if details:
        print("  Preprocessed")
        print(f"    {result['preprocessed']}")
        print("  Features")
        for name, value in result["features"].items():
            print(f"    {name}: {value}")


def print_json(payload):
    print(json.dumps(payload, indent=2))


def cmd_scan(args):
    theme = Theme(color_enabled(args))
    runtime = NeurisRuntime(args.model_dir)
    text = read_text_arg(args)
    result = runtime.scan(text)
    if args.json:
        print_json(result)
        return
    print_scan(result, theme, details=args.details)


def cmd_features(args):
    text = read_text_arg(args)
    features = feature_payload(text)
    if args.json:
        print_json(features)
        return

    theme = Theme(color_enabled(args))
    print(theme.purple("Features"))
    for name, value in features.items():
        print(f"  {FEATURE_LABELS[name]}: {value}")


def cmd_preprocess(args):
    text = read_text_arg(args)
    processed = preprocessing_input(text)
    if args.json:
        print_json({"input": text, "preprocessed": processed})
        return
    print(processed)


def clip_text(text, width):
    text = str(text).replace("\n", "\\n")
    if width <= 0:
        return ""
    if len(text) <= width:
        return text
    if width == 1:
        return "~"
    return text[: width - 1] + "~"


def safe_addstr(window, y, x, text, attr=0):
    height, width = window.getmaxyx()
    if y < 0 or x < 0 or y >= height or x >= width:
        return
    try:
        window.addstr(y, x, clip_text(text, width - x), attr)
    except curses.error:
        pass


def safe_addch(window, y, x, ch, attr=0):
    height, width = window.getmaxyx()
    if y < 0 or x < 0 or y >= height or x >= width:
        return
    try:
        window.addstr(y, x, clip_text(ch, width - x), attr)
    except curses.error:
        pass


def draw_box(window, y, x, height, width, title="", attr=0):
    if height < 3 or width < 4:
        return

    safe_addch(window, y, x, "┏", attr)
    safe_addch(window, y, x + width - 1, "┓", attr)
    safe_addch(window, y + height - 1, x, "┗", attr)
    safe_addch(window, y + height - 1, x + width - 1, "┛", attr)

    for col in range(x + 1, x + width - 1):
        safe_addch(window, y, col, "━", attr)
        safe_addch(window, y + height - 1, col, "━", attr)
    for row in range(y + 1, y + height - 1):
        safe_addch(window, row, x, "❙", attr)
        safe_addch(window, row, x + width - 1, "❙", attr)

    if title:
        safe_addstr(window, y, x + 2, f" {clip_text(title, width - 6)} ", attr | curses.A_BOLD)


def init_curses_attrs(args):
    color = not args.no_color and curses.has_colors()
    if color:
        curses.start_color()
        try:
            curses.use_default_colors()
            background = -1
        except curses.error:
            background = curses.COLOR_BLACK
        curses.init_pair(1, curses.COLOR_MAGENTA, background)
        curses.init_pair(2, curses.COLOR_WHITE, background)
        curses.init_pair(3, curses.COLOR_GREEN, background)
        curses.init_pair(4, curses.COLOR_YELLOW, background)
        curses.init_pair(5, curses.COLOR_RED, background)
    else:
        return {
            "purple": 0,
            "bright": curses.A_BOLD,
            "dim": curses.A_DIM,
            "text": 0,
            "good": curses.A_BOLD,
            "warn": curses.A_BOLD,
            "bad": curses.A_BOLD,
        }

    return {
        "purple": curses.color_pair(1),
        "bright": curses.color_pair(1) | curses.A_BOLD,
        "dim": curses.color_pair(1) | curses.A_DIM,
        "text": curses.color_pair(2),
        "good": curses.color_pair(3) | curses.A_BOLD,
        "warn": curses.color_pair(4) | curses.A_BOLD,
        "bad": curses.color_pair(5) | curses.A_BOLD,
    }


def tui_label_attr(label, attrs):
    if label == "SAFE":
        return attrs["good"]
    if label in {"XSS", "SQLI"}:
        return attrs["bad"]
    return attrs["warn"]


def art_lines_for_height(height):
    if height >= len(BLACKHOLE_ART):
        return BLACKHOLE_ART
    if height <= 0:
        return []
    start = max(0, (len(BLACKHOLE_ART) - height) // 2)
    return BLACKHOLE_ART[start:start + height]


def draw_logo(window, y, x, height, width, attrs):
    lines = art_lines_for_height(height)
    start_y = y + max(0, (height - len(lines)) // 2)
    for offset, line in enumerate(lines):
        safe_addstr(window, start_y + offset, x, clip_text(line, width), attrs["bright"])


def draw_top_panel_details(window, y, x, height, width, attrs, recent):
    if width < 12 or height < 3:
        return

    line = y
    bottom = y + height - 1
    safe_addstr(window, line, x, "Details", attrs["bright"])
    line += 1
    for text in CORE_LINES:
        if line > bottom:
            return
        safe_addstr(window, line, x, clip_text(text, width), attrs["text"])
        line += 1

    if line <= bottom:
        line += 1
    if line > bottom:
        return

    safe_addstr(window, line, x, "History", attrs["bright"])
    line += 1
    if recent:
        for item in recent[: max(1, bottom - line + 1)]:
            label = clip_text(item["label"], max(4, width - 7))
            conf = f"{item['confidence'] * 100:4.0f}%"
            safe_addstr(window, line, x, clip_text(f"{label} {conf}", width), tui_label_attr(item["label"], attrs))
            line += 1
            if line > bottom:
                return
    elif line <= bottom:
        safe_addstr(window, line, x, "No scans yet", attrs["dim"])


def draw_top_panels(window, attrs, recent):
    height, width = window.getmaxyx()
    top_y = 2
    if height >= 34:
        top_h = len(BLACKHOLE_ART) + 2
    elif height >= 30:
        top_h = 10
    else:
        top_h = 7

    draw_box(window, top_y, 2, top_h, width - 4, "Neuris V0id", attrs["purple"])
    inner_x = 4
    inner_y = top_y + 1
    inner_h = top_h - 2
    inner_w = width - 8
    art_w = min(max(len(line) for line in BLACKHOLE_ART), inner_w)
    details_x = inner_x + art_w + 2
    details_w = width - details_x - 4

    if details_w >= 12:
        divider_x = inner_x + art_w + 1
        for row in range(inner_y, inner_y + inner_h):
            safe_addch(window, row, divider_x, "❙", attrs["purple"])
        draw_logo(window, inner_y, inner_x, inner_h, art_w, attrs)
        draw_top_panel_details(window, inner_y, details_x, inner_h, details_w, attrs, recent)
    else:
        draw_logo(window, inner_y, inner_x, inner_h, inner_w, attrs)

    return top_y + top_h + 1


def draw_scan_detail_sidebar(window, y, x, height, width, result, attrs):
    if height <= 0 or width <= 0:
        return

    bottom = y + height - 1
    line = y
    safe_addstr(window, line, x, "Details", attrs["bright"])
    line += 1

    if line <= bottom:
        safe_addstr(window, line, x, clip_text(f"Pre: {result['preprocessed']}", width), attrs["text"])
        line += 1

    if line <= bottom:
        safe_addstr(window, line, x, "Features", attrs["bright"])
        line += 1

    available_rows = bottom - line + 1
    if available_rows <= 0:
        return

    col_width = 16 if width >= 48 else 14
    columns = max(1, width // col_width)
    features = list(result["features"].items())
    for index, (name, value) in enumerate(features[: available_rows * columns]):
        col = index // available_rows
        row = index % available_rows
        text = f"{FEATURE_SHORT_LABELS[name]}={compact_feature_value(value)}"
        safe_addstr(window, line + row, x + (col * col_width), clip_text(text, col_width - 1), attrs["text"])


def draw_scan_summary_sidebar(window, y, x, height, width, view, attrs):
    if height <= 0 or width <= 0:
        return

    result = view["result"]
    label = result["prediction"]
    confidence = result["confidence"]
    bottom = y + height - 1
    line = y

    safe_addstr(window, line, x, "Scan", attrs["bright"])
    line += 1
    if line <= bottom:
        safe_addstr(window, line, x, clip_text(view["input"], width), attrs["dim"])
        line += 1
    if line <= bottom:
        verdict = f"{label} {confidence * 100:.2f}%"
        safe_addstr(window, line, x, clip_text(verdict, width), tui_label_attr(label, attrs))
        line += 1
    if line <= bottom:
        safe_addstr(window, line, x, "Scores", attrs["bright"])
        line += 1

    for output_label, score in result["scores"].items():
        if line > bottom:
            return
        score_text = f"{output_label:<6} {score:.3f}"
        safe_addstr(window, line, x, clip_text(score_text, width), tui_label_attr(output_label, attrs))
        line += 1

    reasons = top_reasons(result["features"], limit=max(1, bottom - line))
    if reasons and line <= bottom:
        safe_addstr(window, line, x, "Signals", attrs["bright"])
        line += 1
    for name, value in reasons:
        if line > bottom:
            return
        safe_addstr(window, line, x, clip_text(f"{FEATURE_LABELS[name]}: {value}", width), attrs["text"])
        line += 1


def draw_scan_details(window, line, y, x, height, width, result, attrs, compact=False):
    bottom = y + height - 2
    if line > bottom:
        return

    if compact:
        safe_addstr(window, line, x + 2, "Details", attrs["bright"])
        line += 1
        if line > bottom:
            return
        preprocessed = clip_text(f"Preprocessed: {result['preprocessed']}", width - 8)
        safe_addstr(window, line, x + 4, preprocessed, attrs["text"])
        line += 1
    else:
        line += 1
        if line > bottom:
            return
        safe_addstr(window, line, x + 2, "Preprocessed", attrs["bright"])
        line += 1
        if line <= bottom:
            safe_addstr(window, line, x + 4, result["preprocessed"], attrs["text"])
            line += 2
        if line > bottom:
            return
        safe_addstr(window, line, x + 2, "Features", attrs["bright"])
        line += 1

    available = bottom - line + 1
    if available <= 0:
        return

    features = list(result["features"].items())
    for name, value in features[:available]:
        safe_addstr(window, line, x + 4, f"{name}: {value}", attrs["text"])
        line += 1


def draw_scan_view(window, y, x, height, width, view, attrs, details):
    if details and width >= 58:
        content_y = y + 2
        content_h = max(1, height - 3)
        left_x = x + 2
        left_w = min(52, max(34, width - 27))
        divider_x = left_x + left_w + 1
        right_x = divider_x + 2
        right_w = max(1, (x + width - 2) - right_x)
        for row in range(y + 1, y + height - 1):
            safe_addch(window, row, divider_x, "❙", attrs["purple"])
        draw_scan_detail_sidebar(window, content_y, left_x, content_h, left_w, view["result"], attrs)
        draw_scan_summary_sidebar(window, content_y, right_x, content_h, right_w, view, attrs)
        return

    result = view["result"]
    label = result["prediction"]
    confidence = result["confidence"]
    line = y + 2

    safe_addstr(window, line, x + 2, "Input", attrs["dim"])
    safe_addstr(window, line, x + 12, clip_text(view["input"], width - 16), attrs["text"])
    line += 2

    safe_addstr(window, line, x + 2, "Prediction", attrs["dim"])
    safe_addstr(window, line, x + 15, label, tui_label_attr(label, attrs))
    safe_addstr(window, line, x + 34, f"{confidence * 100:.2f}%", attrs["bright"])
    bar_w = min(32, max(10, width - 54))
    safe_addstr(window, line, x + 46, f"[{confidence_bar(confidence, bar_w)}]", attrs["purple"])
    line += 2

    if height < 14:
        if details:
            draw_scan_details(window, line, y, x, height, width, result, attrs, compact=True)
            return

        score_text = " ".join(
            f"{output_label}:{score:.2f}"
            for output_label, score in result["scores"].items()
        )
        safe_addstr(window, line, x + 2, "Scores", attrs["bright"])
        safe_addstr(window, line + 1, x + 4, score_text, attrs["text"])
        reasons = top_reasons(result["features"], limit=2)
        if reasons and line + 3 < y + height - 1:
            signal_text = " | ".join(
                f"{FEATURE_LABELS[name]}: {value}"
                for name, value in reasons
            )
            safe_addstr(window, line + 3, x + 2, "Signals", attrs["bright"])
            safe_addstr(window, line + 4, x + 4, signal_text, attrs["text"])
        return

    safe_addstr(window, line, x + 2, "Scores", attrs["bright"])
    line += 1
    for output_label, score in result["scores"].items():
        if line >= y + height - 2:
            return
        safe_addstr(window, line, x + 4, f"{output_label:<18}", tui_label_attr(output_label, attrs))
        safe_addstr(window, line, x + 25, f"{score:.4f}", attrs["text"])
        safe_addstr(window, line, x + 34, confidence_bar(score, min(24, max(8, width - 40))), attrs["purple"])
        line += 1

    reasons = top_reasons(result["features"], limit=5)
    if reasons and line < y + height - 2:
        line += 1
        safe_addstr(window, line, x + 2, "Signals", attrs["bright"])
        line += 1
        for name, value in reasons:
            if line >= y + height - 2:
                return
            safe_addstr(window, line, x + 4, f"- {FEATURE_LABELS[name]}: {value}", attrs["text"])
            line += 1

    if details:
        draw_scan_details(window, line, y, x, height, width, result, attrs)


def draw_features_view(window, y, x, height, width, view, attrs):
    safe_addstr(window, y + 2, x + 2, "Feature extraction", attrs["bright"])
    safe_addstr(window, y + 3, x + 2, clip_text(view["input"], width - 4), attrs["dim"])
    line = y + 5
    for name, value in view["features"].items():
        if line >= y + height - 2:
            return
        safe_addstr(window, line, x + 4, f"{FEATURE_LABELS[name]:<30}", attrs["text"])
        safe_addstr(window, line, x + 36, str(value), attrs["purple"])
        line += 1


def draw_clean_view(window, y, x, height, width, view, attrs):
    safe_addstr(window, y + 2, x + 2, "Normalized payload", attrs["bright"])
    safe_addstr(window, y + 4, x + 2, "Original", attrs["dim"])
    safe_addstr(window, y + 5, x + 4, clip_text(view["input"], width - 8), attrs["text"])
    safe_addstr(window, y + 7, x + 2, "Preprocessed", attrs["dim"])
    safe_addstr(window, y + 8, x + 4, clip_text(view["preprocessed"], width - 8), attrs["purple"])


def draw_help_view(window, y, x, attrs):
    safe_addstr(window, y + 2, x + 2, "Neuris command screen", attrs["bright"])
    safe_addstr(window, y + 4, x + 2, "Type a payload and press Enter to scan it.", attrs["text"])
    safe_addstr(window, y + 5, x + 2, "The display updates in place; it does not print a scrolling log.", attrs["dim"])
    for offset, line in enumerate(HELP_LINES, start=7):
        safe_addstr(window, y + offset, x + 4, line, attrs["text"])


def draw_result_panel(window, attrs, state, y):
    height, width = window.getmaxyx()
    panel_h = max(7, height - y - 4)
    draw_box(window, y, 2, panel_h, width - 4, "Screen", attrs["purple"])

    view = state["view"]
    if view is None:
        safe_addstr(window, y + 2, 4, "Ready.", attrs["bright"])
        safe_addstr(window, y + 4, 4, "Enter a payload below to scan it.", attrs["text"])
        safe_addstr(window, y + 5, 4, "Example: <script>alert(1)</script>", attrs["dim"])
        return

    kind = view["kind"]
    if kind == "scan":
        draw_scan_view(window, y, 2, panel_h, width - 4, view, attrs, state["details"])
    elif kind == "features":
        draw_features_view(window, y, 2, panel_h, width - 4, view, attrs)
    elif kind == "clean":
        draw_clean_view(window, y, 2, panel_h, width - 4, view, attrs)
    elif kind == "help":
        draw_help_view(window, y, 2, attrs)


def draw_input_area(window, attrs, state, buffer):
    height, width = window.getmaxyx()
    separator_y = height - 4
    for col in range(width):
        safe_addch(window, separator_y, col, "─", attrs["purple"])

    mode = "details:on" if state["details"] else "details:off"
    safe_addstr(window, height - 3, 2, mode, attrs["dim"])
    safe_addstr(window, height - 3, 18, state["message"], attrs["dim"])

    prompt = "neuris > "
    prompt_y = height - 2
    prompt_x = 2
    safe_addstr(window, prompt_y, prompt_x, prompt, attrs["bright"])
    input_x = prompt_x + len(prompt)
    available = max(1, width - input_x - 2)
    display_buffer = buffer[-available:]
    safe_addstr(window, prompt_y, input_x, display_buffer, attrs["text"])
    return prompt_y, input_x + min(len(display_buffer), available)


def draw_tui(window, attrs, state, buffer):
    window.erase()
    height, width = window.getmaxyx()

    if height < 24 or width < 80:
        safe_addstr(window, 1, 2, "Neuris needs at least 80x24 for the full screen.", attrs["bright"])
        safe_addstr(window, 3, 2, f"Current size: {width}x{height}", attrs["dim"])
        safe_addstr(window, 5, 2, "Resize the terminal or use: neuris scan '<payload>'", attrs["text"])
        window.refresh()
        return min(height - 1, 6), 2

    safe_addstr(window, 0, 2, "Neuris", attrs["bright"])
    safe_addstr(window, 0, 11, "decode -> features -> neural verdict", attrs["dim"])
    safe_addstr(window, 0, max(2, width - 32), "AI built and trained from scratch", attrs["dim"])

    result_y = draw_top_panels(window, attrs, state["recent"])
    draw_result_panel(window, attrs, state, result_y)
    cursor_y, cursor_x = draw_input_area(window, attrs, state, buffer)
    window.move(cursor_y, min(cursor_x, width - 1))
    window.refresh()
    return cursor_y, min(cursor_x, width - 1)


def process_tui_line(line, state):
    payload = line.strip()
    if not payload:
        return True

    command, _, value = payload.partition(" ")
    command = command.lower()

    if command in {"/exit", "/quit", "exit", "quit"}:
        return False
    if command == "/help":
        state["view"] = {"kind": "help"}
        state["message"] = "help opened"
        return True
    if command == "/details":
        state["details"] = not state["details"]
        state["message"] = "details on for scans" if state["details"] else "details off"
        return True
    if command == "/features":
        if not value:
            state["message"] = "usage: /features <payload>"
            return True
        state["view"] = {
            "kind": "features",
            "input": value,
            "features": feature_payload(value),
        }
        state["message"] = "features extracted"
        return True
    if command in {"/clean", "/preprocess"}:
        if not value:
            state["message"] = "usage: /clean <payload>"
            return True
        state["view"] = {
            "kind": "clean",
            "input": value,
            "preprocessed": preprocessing_input(value),
        }
        state["message"] = "payload normalized"
        return True

    result = state["runtime"].scan(line)
    state["view"] = {
        "kind": "scan",
        "input": line,
        "result": result,
    }
    state["recent"].insert(
        0,
        {
            "label": result["prediction"],
            "confidence": result["confidence"],
            "input": line,
        },
    )
    state["recent"] = state["recent"][:5]
    state["message"] = "scan complete"
    return True


def run_tui(args):
    def wrapped(window):
        curses.curs_set(1)
        window.keypad(True)
        attrs = init_curses_attrs(args)
        state = {
            "runtime": NeurisRuntime(args.model_dir),
            "details": args.details,
            "recent": [],
            "view": None,
            "message": "type /help for commands",
        }
        buffer = ""

        while True:
            cursor_y, cursor_x = draw_tui(window, attrs, state, buffer)
            try:
                window.move(cursor_y, cursor_x)
            except curses.error:
                pass

            key = window.get_wch()
            if isinstance(key, str):
                if key in {"\n", "\r"}:
                    if not process_tui_line(buffer, state):
                        break
                    buffer = ""
                elif key in {"\b", "\x7f"}:
                    buffer = buffer[:-1]
                elif key == "\x03":
                    break
                elif key == "\x15":
                    buffer = ""
                elif key.isprintable():
                    buffer += key
            elif key in {curses.KEY_BACKSPACE, curses.KEY_DC}:
                buffer = buffer[:-1]
            elif key == curses.KEY_RESIZE:
                continue

    curses.wrapper(wrapped)


def print_help(theme):
    print(theme.purple("Commands"))
    print("  /help                  Show this help")
    print("  /details               Toggle detailed scan view")
    print("  /features <payload>    Extract features only")
    print("  /clean <payload>       Show normalized payload")
    print("  /exit                  Leave the console")
    print()
    print(theme.dim("Anything else is scanned as a payload."))


def run_line_interactive(args):
    theme = Theme(color_enabled(args))
    runtime = NeurisRuntime(args.model_dir)
    details = args.details

    print_banner(theme)

    while True:
        try:
            line = input(theme.bright_purple("neuris") + theme.purple(" > "))
        except (EOFError, KeyboardInterrupt):
            print()
            print(theme.dim("bye"))
            return

        payload = line.strip()
        if not payload:
            continue

        command, _, value = payload.partition(" ")
        command = command.lower()

        if command in {"/exit", "/quit", "exit", "quit"}:
            print(theme.dim("bye"))
            return
        if command == "/help":
            print_help(theme)
            continue
        if command == "/details":
            details = not details
            state = "on" if details else "off"
            print(theme.dim(f"details {state} for scans"))
            continue
        if command == "/features":
            if not value:
                print(theme.yellow("usage: /features <payload>"))
                continue
            for name, feature_value in feature_payload(value).items():
                print(f"  {FEATURE_LABELS[name]}: {feature_value}")
            continue
        if command in {"/clean", "/preprocess"}:
            if not value:
                print(theme.yellow("usage: /clean <payload>"))
                continue
            print(preprocessing_input(value))
            continue

        result = runtime.scan(line)
        print_scan(result, theme, details=details)


def run_interactive(args):
    if sys.stdin.isatty() and sys.stdout.isatty():
        run_tui(args)
        return
    run_line_interactive(args)


def add_text_input_args(parser):
    parser.add_argument("text", nargs="?", help="Input text. Use '-' to read from stdin.")
    parser.add_argument("--stdin", action="store_true", help="Read input text from stdin.")


def add_output_args(parser):
    parser.add_argument("--json", action="store_true", help="Print JSON output.")
    parser.add_argument(
        "--no-color",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Disable ANSI colors.",
    )


def build_parser():
    parser = argparse.ArgumentParser(
        prog="neuris",
        description="Purple terminal CLI for using the Neuris payload classifier.",
    )
    parser.add_argument(
        "--model-dir",
        default=str(DEFAULT_MODEL_DIR),
        help="Directory containing hidden_N_*.json and output_N_*.json model files.",
    )
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors.")
    parser.add_argument(
        "--details",
        action="store_true",
        help="Show preprocessed text and all feature values in scan output.",
    )

    subparsers = parser.add_subparsers(dest="command")

    scan_parser = subparsers.add_parser(
        "scan",
        aliases=["predict"],
        help="Scan one input string.",
    )
    add_text_input_args(scan_parser)
    add_output_args(scan_parser)
    scan_parser.add_argument(
        "--details",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Show preprocessed text and all feature values.",
    )
    scan_parser.set_defaults(handler=cmd_scan)

    features_parser = subparsers.add_parser("features", help="Extract model features.")
    add_text_input_args(features_parser)
    add_output_args(features_parser)
    features_parser.set_defaults(handler=cmd_features)

    preprocess_parser = subparsers.add_parser(
        "preprocess",
        aliases=["clean"],
        help="Normalize one input string.",
    )
    add_text_input_args(preprocess_parser)
    add_output_args(preprocess_parser)
    preprocess_parser.set_defaults(handler=cmd_preprocess)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command is None:
            run_interactive(args)
        else:
            args.handler(args)
    except ValueError as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
