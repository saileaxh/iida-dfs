# DeepFuncSimilar IDA plugin.
#
# Install layout:
#   funcsim.py
#   funcsim/
#     encoder.onnx
#     encoder.onnx.json
#
# User-side dependencies must be installed into IDA's Python or plugin-local:
#   funcsim/site-packages

import datetime
import json
import math
import os
import re
import sys

import idaapi
import ida_bytes
import ida_funcs
import ida_gdl
import ida_kernwin
import ida_name
import ida_nalt
import ida_xref
import idautils
import idc


PLUGIN_NAME = "DeepFuncSimilar"
PLUGIN_MENU_ROOT = "DeepFuncSimilar"
POPUP_EXPORT_MENU = PLUGIN_MENU_ROOT + "/导出/"
MENU_RANK_JSON = "Edit/%s/匹配/由 JSON 匹配..." % PLUGIN_MENU_ROOT
MENU_RANK_CLIPBOARD = "Edit/%s/匹配/由剪贴板匹配..." % PLUGIN_MENU_ROOT
ACTION_EXPORT_JSON = "deepfuncsimilar:export_current_function_json"
ACTION_EXPORT_CLIPBOARD = "deepfuncsimilar:export_current_function_clipboard"
ACTION_RANK_JSON = "deepfuncsimilar:rank_current_file_by_json"
ACTION_RANK_CLIPBOARD = "deepfuncsimilar:rank_current_file_by_clipboard"
SCHEMA_FUNCTION = "funcsim.ida.function.v1"


def plugin_dir():
    try:
        return os.path.dirname(os.path.abspath(__file__))
    except NameError:
        return os.getcwd()


def asset_dir():
    return os.path.join(plugin_dir(), "funcsim")


def model_path():
    return os.path.join(asset_dir(), "encoder.onnx")


def meta_path():
    return os.path.join(asset_dir(), "encoder.onnx.json")


def load_meta():
    path = meta_path()
    if not os.path.exists(path):
        raise RuntimeError("model metadata not found: %s" % path)
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def add_local_dependency_paths():
    candidates = [
        os.path.join(asset_dir(), "site-packages"),
        os.path.join(asset_dir(), "Lib", "site-packages"),
    ]
    for path in candidates:
        if os.path.isdir(path) and path not in sys.path:
            sys.path.insert(0, path)


def python_environment_report():
    lines = [
        "IDA Python executable: %s" % getattr(sys, "executable", ""),
        "IDA Python version: %s" % sys.version.replace("\n", " "),
        "Plugin directory: %s" % plugin_dir(),
        "Local dependency directory: %s" % os.path.join(asset_dir(), "site-packages"),
        "sys.path:",
    ]
    lines.extend("  %s" % p for p in sys.path)
    return "\n".join(lines)


def lazy_import_runtime():
    add_local_dependency_paths()
    try:
        import numpy as np
        import onnxruntime as ort
        return np, ort
    except Exception as exc:
        raise RuntimeError(
            "DeepFuncSimilar needs numpy and onnxruntime in IDA's Python environment.\n"
            "The numpy you installed is not visible to this IDA Python.\n\n"
            "Option A: install into the exact Python shown below.\n"
            "Option B: install plugin-local dependencies matching IDA Python 3.11 x64:\n"
            "  python D:\\repos\\function-similar\\data\\install_ida_funcsim_deps.py --target \"%s\"\n\n"
            "Import error: %s\n\n%s" % (
                os.path.join(asset_dir(), "site-packages"),
                exc,
                python_environment_report(),
            )
        )


def sanitize_filename(name):
    name = re.sub(r"[\\/:*?\"<>|]+", "_", name or "sub")
    name = re.sub(r"\s+", "_", name).strip("._")
    return name[:120] or "sub"


def now_utc():
    return datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def image_base():
    try:
        return int(ida_nalt.get_imagebase())
    except Exception:
        return 0


def database_path():
    try:
        return idaapi.get_path(idaapi.PATH_TYPE_IDB)
    except Exception:
        try:
            return idc.get_idb_path()
        except Exception:
            return ""


def choose_directory(default_dir, title):
    default_dir = os.path.abspath(os.path.expanduser(default_dir or "."))
    ask_dir = getattr(ida_kernwin, "ask_dir", None)
    if ask_dir is not None:
        return ask_dir(default_dir, title)

    for module_name in ("PyQt5.QtWidgets", "PySide6.QtWidgets", "PySide2.QtWidgets"):
        try:
            module = __import__(module_name, fromlist=["QFileDialog"])
            path = module.QFileDialog.getExistingDirectory(None, title, default_dir)
            if path:
                return str(path)
            return None
        except Exception:
            pass

    path = ida_kernwin.ask_str(default_dir, 0, title + " (enter directory path)")
    if not path:
        return None
    path = os.path.abspath(os.path.expanduser(path.strip().strip('"')))
    if not os.path.isdir(path):
        try:
            os.makedirs(path, exist_ok=True)
        except OSError as exc:
            ida_kernwin.warning("Could not create directory:\n%s\n%s" % (path, exc))
            return None
    return path


def qt_widgets_module():
    for module_name in ("PyQt5.QtWidgets", "PySide6.QtWidgets", "PySide2.QtWidgets"):
        try:
            return __import__(module_name, fromlist=["QApplication"])
        except Exception:
            pass
    return None


def set_clipboard_text(text):
    for name in ("set_clipboard_text", "clipboard_set_text", "copy_text_to_clipboard"):
        func = getattr(ida_kernwin, name, None)
        if func is None:
            continue
        try:
            func(text)
            return True
        except Exception:
            pass

    module = qt_widgets_module()
    if module is not None:
        app = module.QApplication.instance()
        if app is not None:
            app.clipboard().setText(text)
            return True
    raise RuntimeError("无法访问剪贴板")


def get_clipboard_text():
    for name in ("get_clipboard_text", "clipboard_get_text"):
        func = getattr(ida_kernwin, name, None)
        if func is None:
            continue
        try:
            text = func()
            if text is not None:
                return str(text)
        except Exception:
            pass

    module = qt_widgets_module()
    if module is not None:
        app = module.QApplication.instance()
        if app is not None:
            return str(app.clipboard().text() or "")
    raise RuntimeError("无法读取剪贴板")


def hex_ea(ea):
    return "0x%x" % int(ea)


def get_chunks(func):
    chunks = []
    try:
        for start, end in idautils.Chunks(func.start_ea):
            if start < end:
                chunks.append((int(start), int(end)))
    except Exception:
        chunks = [(int(func.start_ea), int(func.end_ea))]
    return chunks


def read_function_bytes(chunks):
    out = bytearray()
    for start, end in chunks:
        size = max(0, end - start)
        data = ida_bytes.get_bytes(start, size)
        if data is None:
            data = b"\x00" * size
        out.extend(data)
    return bytes(out)


def summarize_long_bytes(raw, max_len):
    if len(raw) <= max_len:
        return raw
    if max_len < 256:
        return raw[:max_len]
    prefix_len = max_len // 4
    suffix_len = max_len // 4
    middle_budget = max_len - prefix_len - suffix_len
    middle = raw[prefix_len:len(raw) - suffix_len]
    out = bytearray(raw[:prefix_len])
    if middle_budget > 0:
        if len(middle) <= middle_budget:
            out.extend(middle)
        else:
            chunks = 8
            chunk_len = max(1, middle_budget // chunks)
            chunks = max(1, middle_budget // chunk_len)
            if chunks == 1:
                starts = [(len(middle) - chunk_len) // 2]
            else:
                span = len(middle) - chunk_len
                starts = [round(i * span / (chunks - 1)) for i in range(chunks)]
            used = 0
            for start in starts:
                if used >= middle_budget:
                    break
                take = min(chunk_len, middle_budget - used)
                out.extend(middle[start:start + take])
                used += take
    out.extend(raw[-suffix_len:])
    return bytes(out[:max_len])


def byte_tokens(raw, max_len):
    view = summarize_long_bytes(raw, max_len)
    tokens = [0] * max_len
    for i, b in enumerate(view):
        tokens[i] = int(b) + 1
    return tokens, len(view)


def byte_stats(raw):
    if not raw:
        return [0.0] * 21
    n = float(len(raw))
    hist = [0] * 256
    for b in raw:
        hist[b] += 1
    entropy = 0.0
    for count in hist:
        if count:
            p = count / n
            entropy -= p * math.log(p, 2)
    entropy /= 8.0
    printable = sum(hist[32:127]) / n
    zero = hist[0] / n
    ff = hist[255] / n
    unique = sum(1 for c in hist if c) / 256.0
    bins16 = [sum(hist[i * 16:(i + 1) * 16]) / n for i in range(16)]
    return [entropy, printable, zero, ff, unique] + bins16


def xref_kind(xref_type):
    call_types = {getattr(ida_xref, "fl_CF", -100), getattr(ida_xref, "fl_CN", -101)}
    jump_types = {getattr(ida_xref, "fl_JF", -102), getattr(ida_xref, "fl_JN", -103)}
    flow_types = {getattr(ida_xref, "fl_F", -104)}
    if xref_type in call_types:
        return 0
    if xref_type in jump_types:
        return 1
    if xref_type in flow_types:
        return 2
    if xref_type == getattr(ida_xref, "dr_O", -105):
        return 3
    if xref_type == getattr(ida_xref, "dr_R", -106):
        return 4
    if xref_type == getattr(ida_xref, "dr_W", -107):
        return 5
    if xref_type == getattr(ida_xref, "dr_T", -108):
        return 6
    if xref_type == getattr(ida_xref, "dr_I", -109):
        return 7
    return 11


def is_probable_string(ea):
    try:
        if ida_bytes.get_strlit_contents(ea, -1, ida_nalt.STRTYPE_C) is not None:
            return True
    except Exception:
        pass
    try:
        name = ida_name.get_name(ea) or ""
        return "str" in name.lower() or "unicode" in name.lower()
    except Exception:
        return False


def flowchart_block_count(func):
    try:
        return sum(1 for _ in ida_gdl.FlowChart(func))
    except Exception:
        return 0


def function_heads(chunks):
    for start, end in chunks:
        for ea in idautils.Heads(start, end):
            yield int(ea)


def collect_xref_features(func, chunks):
    out_kind = [0.0] * 12
    in_kind = [0.0] * 12
    out_strings = 0.0
    out_external = 0.0
    out_internal = 0.0
    out_callees = set()
    in_callers = set()

    for ea in function_heads(chunks):
        for xr in idautils.XrefsFrom(ea, 0):
            kind = xref_kind(xr.type)
            out_kind[kind] += 1.0
            target_func = ida_funcs.get_func(xr.to)
            if target_func is None:
                out_external += 1.0
            else:
                out_internal += 1.0
                if kind == 0:
                    out_callees.add(int(target_func.start_ea))
            if is_probable_string(xr.to):
                out_strings += 1.0
        for xr in idautils.XrefsTo(ea, 0):
            kind = xref_kind(xr.type)
            in_kind[kind] += 1.0
            src_func = ida_funcs.get_func(xr.frm)
            if src_func is not None and kind == 0:
                in_callers.add(int(src_func.start_ea))

    vals = []
    vals.extend(math.log1p(x) for x in out_kind)
    vals.extend(math.log1p(x) for x in in_kind)
    vals.extend([
        math.log1p(out_strings),
        math.log1p(out_external),
        math.log1p(out_internal),
        math.log1p(len(out_callees)),
        math.log1p(len(in_callers)),
    ])
    return vals


def scalar_features(func, raw, chunks, max_len):
    total_bytes = sum(end - start for start, end in chunks)
    actual_len = len(raw)
    block_count = flowchart_block_count(func)
    # The trained PPBIN field for instruction_count was effectively zero.
    # Keep it zero to stay close to training distribution.
    instruction_count = 0
    base = [
        math.log1p(total_bytes),
        math.log1p(actual_len),
        min(actual_len / max(max_len, 1), 16.0),
        math.log1p(len(chunks)),
        math.log1p(block_count),
        math.log1p(instruction_count),
        1.0,
        1.0 / 16.0,
    ]
    return base + byte_stats(raw) + collect_xref_features(func, chunks)


def max_len_from_meta(meta):
    return int(meta.get("byte_token_budget") or meta.get("max_len") or 2048)


def extract_function_record(ea, meta=None):
    func = ida_funcs.get_func(ea)
    if func is None:
        raise ValueError("address is not inside a function")
    if meta is None:
        meta = load_meta()
    max_len = max_len_from_meta(meta)
    chunks = get_chunks(func)
    raw = read_function_bytes(chunks)
    tokens, token_len = byte_tokens(raw, max_len)
    scalars = scalar_features(func, raw, chunks, max_len)
    expected = len(meta.get("scalar_feature_names", []))
    if expected and len(scalars) != expected:
        raise ValueError("scalar feature count mismatch: got %d, expected %d" % (len(scalars), expected))

    name = ida_funcs.get_func_name(func.start_ea) or ida_name.get_name(func.start_ea) or ("sub_%x" % func.start_ea)
    base = image_base()
    return {
        "schema": SCHEMA_FUNCTION,
        "created_utc": now_utc(),
        "ida": {
            "input_file": idaapi.get_input_file_path(),
            "image_base": hex_ea(base),
            "database": database_path(),
        },
        "function": {
            "name": name,
            "ea": hex_ea(func.start_ea),
            "rva": hex_ea(func.start_ea - base) if base else hex_ea(func.start_ea),
            "end_ea": hex_ea(func.end_ea),
            "size": int(sum(end - start for start, end in chunks)),
            "chunk_count": int(len(chunks)),
            "chunks": [[hex_ea(start), hex_ea(end)] for start, end in chunks],
            "token_length": int(token_len),
        },
        "model": {
            "token_policy": meta.get("token_policy", "tokens are byte value + 1; 0 is padding"),
            "scalar_feature_names": meta.get("scalar_feature_names", []),
            "model_policy": meta.get("model_policy", "single encoder"),
        },
        "features": {
            "tokens": tokens,
            "scalars": [float(x) for x in scalars],
        },
    }


def current_function_record(ea=None):
    if ea is None or ea == idaapi.BADADDR:
        ea = ida_kernwin.get_screen_ea()
    func = ida_funcs.get_func(ea)
    if func is None:
        raise ValueError("光标不在函数内")
    meta = load_meta()
    return extract_function_record(func.start_ea, meta)


def function_record_filename(rec):
    fn = rec.get("function", {})
    name = fn.get("name") or "sub"
    rva = str(fn.get("rva") or "").replace("0x", "")
    if rva:
        return "%s_%s.json" % (sanitize_filename(name), sanitize_filename(rva))
    return "%s.json" % sanitize_filename(name)


def function_json_text(rec):
    return json.dumps(rec, ensure_ascii=False, indent=2) + "\n"


def export_current_function_json(ea=None):
    try:
        rec = current_function_record(ea)
    except Exception as exc:
        ida_kernwin.warning("DeepFuncSimilar 导出失败:\n%s" % exc)
        return False

    out_dir = choose_directory(os.path.expanduser("~"), "选择导出目录")
    if not out_dir:
        return False
    try:
        out_path = os.path.join(out_dir, function_record_filename(rec))
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(function_json_text(rec))
        ida_kernwin.info("已导出函数 JSON:\n%s" % out_path)
        return True
    except Exception as exc:
        ida_kernwin.warning("DeepFuncSimilar 导出失败:\n%s" % exc)
        return False


def export_current_function_clipboard(ea=None):
    try:
        rec = current_function_record(ea)
        set_clipboard_text(function_json_text(rec))
        fn = rec.get("function", {})
        ida_kernwin.info("已导出到剪贴板:\n%s %s" % (fn.get("name", ""), fn.get("rva", "")))
        return True
    except Exception as exc:
        ida_kernwin.warning("DeepFuncSimilar 导出到剪贴板失败:\n%s" % exc)
        return False


def create_session(ort, threads):
    path = model_path()
    if not os.path.exists(path):
        raise RuntimeError("ONNX model not found: %s" % path)
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = max(1, int(threads))
    opts.inter_op_num_threads = 1
    return ort.InferenceSession(path, sess_options=opts, providers=["CPUExecutionProvider"])


def normalize_scalars(np, scalars, mean, std):
    return ((scalars.astype(np.float32) - mean) / std).astype(np.float32)


def encode_batch(np, session, records, mean, std):
    tokens = np.asarray([r["features"]["tokens"] for r in records], dtype=np.int64)
    scalars = np.asarray([r["features"]["scalars"] for r in records], dtype=np.float32)
    scalars = normalize_scalars(np, scalars, mean, std)
    return session.run(None, {"tokens": tokens, "scalars": scalars})[0]


def result_row(rank, score, rec):
    fn = rec.get("function", {})
    return {
        "rank": int(rank),
        "similarity": float(score),
        "name": fn.get("name", ""),
        "ea": fn.get("ea", ""),
        "rva": fn.get("rva", ""),
        "size": int(fn.get("size", 0) or 0),
        "chunk_count": int(fn.get("chunk_count", 0) or 0),
    }


def ensure_target_record(target, source_label):
    if not isinstance(target, dict):
        raise RuntimeError("目标不是 JSON 对象: %s" % source_label)
    if "features" not in target:
        raise RuntimeError("目标 JSON 没有 features: %s" % source_label)
    features = target.get("features") or {}
    if "tokens" not in features or "scalars" not in features:
        raise RuntimeError("目标 JSON 缺少 tokens 或 scalars: %s" % source_label)
    return target


def load_target_record_from_file(target_json):
    with open(target_json, "r", encoding="utf-8") as f:
        return ensure_target_record(json.load(f), target_json)


def rank_current_file_record(target, top_k, target_label, threads=1, batch_size=256):
    np, ort = lazy_import_runtime()
    meta = load_meta()
    mean = np.asarray(meta["scalar_mean"], dtype=np.float32)
    std = np.asarray(meta["scalar_std"], dtype=np.float32)
    session = create_session(ort, threads)

    target = ensure_target_record(target, target_label)

    target_emb = encode_batch(np, session, [target], mean, std)[0]
    funcs = list(idautils.Functions())
    total = len(funcs)
    rows = []
    batch = []
    scanned = 0
    encoded = 0

    ida_kernwin.show_wait_box("DeepFuncSimilar 正在扫描: 0/%d" % total)
    try:
        for ea in funcs:
            scanned += 1
            if scanned % 50 == 1 or scanned == total:
                ida_kernwin.replace_wait_box("DeepFuncSimilar 正在扫描: %d/%d" % (scanned, total))
                if ida_kernwin.user_cancelled():
                    raise RuntimeError("扫描已取消")
            try:
                batch.append(extract_function_record(ea, meta))
            except Exception as exc:
                ida_kernwin.msg("[DeepFuncSimilar] 已跳过 0x%x: %s\n" % (ea, exc))
            if len(batch) >= batch_size:
                ida_kernwin.replace_wait_box("DeepFuncSimilar 正在编码: %d/%d" % (encoded + len(batch), total))
                emb = encode_batch(np, session, batch, mean, std)
                scores = emb @ target_emb
                for score, rec in zip(scores, batch):
                    rows.append((float(score), rec))
                encoded += len(batch)
                batch = []
        if batch:
            ida_kernwin.replace_wait_box("DeepFuncSimilar 正在编码: %d/%d" % (encoded + len(batch), total))
            emb = encode_batch(np, session, batch, mean, std)
            scores = emb @ target_emb
            for score, rec in zip(scores, batch):
                rows.append((float(score), rec))
            encoded += len(batch)
    finally:
        ida_kernwin.hide_wait_box()

    rows.sort(key=lambda x: x[0], reverse=True)
    limit = len(rows) if top_k <= 0 else min(top_k, len(rows))
    ranked = [result_row(i + 1, score, rec) for i, (score, rec) in enumerate(rows[:limit])]
    return ranked, encoded


def rank_current_file(target_json, top_k, threads=1, batch_size=256):
    target = load_target_record_from_file(target_json)
    target_label = os.path.basename(target_json)
    return rank_current_file_record(target, top_k, target_label, threads=threads, batch_size=batch_size)


class RankChooser(ida_kernwin.Choose):
    def __init__(self, title, rows):
        ida_kernwin.Choose.__init__(
            self,
            title,
            [["排名", 8], ["相似度", 12], ["RVA", 14], ["EA", 18], ["大小", 8], ["函数名", 50]],
        )
        self.rows = rows

    def OnGetSize(self):
        return len(self.rows)

    def OnGetLine(self, n):
        row = self.rows[n]
        return [
            str(row.get("rank", "")),
            "%.6f" % float(row.get("similarity", 0.0)),
            row.get("rva", ""),
            row.get("ea", ""),
            str(row.get("size", "")),
            row.get("name", ""),
        ]

    def OnSelectLine(self, n):
        try:
            ida_kernwin.jumpto(int(str(self.rows[n].get("ea", "0")), 16))
        except Exception:
            pass
        return 1


def rank_current_file_by_json():
    target_json = ida_kernwin.ask_file(False, "*.json", "选择目标函数 JSON")
    if not target_json:
        return False
    top_k = ida_kernwin.ask_long(200, "显示前 K 个结果（0 = 全部）")
    if top_k is None:
        return False
    try:
        ranked, count = rank_current_file(target_json, int(top_k), threads=1, batch_size=256)
        chooser = RankChooser("DeepFuncSimilar 匹配结果: %s (%d 个函数)" % (os.path.basename(target_json), count), ranked)
        chooser.Show()
        return True
    except Exception as exc:
        try:
            ida_kernwin.hide_wait_box()
        except Exception:
            pass
        ida_kernwin.warning("DeepFuncSimilar 匹配失败:\n%s" % exc)
        return False


def rank_current_file_by_clipboard():
    try:
        text = get_clipboard_text().strip()
        if not text:
            ida_kernwin.warning("剪贴板为空。")
            return False
        target = ensure_target_record(json.loads(text), "剪贴板")
    except Exception as exc:
        ida_kernwin.warning("无法从剪贴板读取目标函数 JSON:\n%s" % exc)
        return False

    top_k = ida_kernwin.ask_long(200, "显示前 K 个结果（0 = 全部）")
    if top_k is None:
        return False
    try:
        ranked, count = rank_current_file_record(target, int(top_k), "剪贴板", threads=1, batch_size=256)
        chooser = RankChooser("DeepFuncSimilar 匹配结果: 剪贴板 (%d 个函数)" % count, ranked)
        chooser.Show()
        return True
    except Exception as exc:
        try:
            ida_kernwin.hide_wait_box()
        except Exception:
            pass
        ida_kernwin.warning("DeepFuncSimilar 匹配失败:\n%s" % exc)
        return False


class ExportJsonAction(ida_kernwin.action_handler_t):
    def activate(self, ctx):
        ea = getattr(ctx, "cur_ea", idaapi.BADADDR)
        if ea == idaapi.BADADDR:
            ea = ida_kernwin.get_screen_ea()
        export_current_function_json(ea)
        return 1

    def update(self, ctx):
        ea = getattr(ctx, "cur_ea", idaapi.BADADDR)
        if ea == idaapi.BADADDR:
            ea = ida_kernwin.get_screen_ea()
        if ida_funcs.get_func(ea) is not None:
            return ida_kernwin.AST_ENABLE_FOR_WIDGET
        return ida_kernwin.AST_DISABLE_FOR_WIDGET


class ExportClipboardAction(ExportJsonAction):
    def activate(self, ctx):
        ea = getattr(ctx, "cur_ea", idaapi.BADADDR)
        if ea == idaapi.BADADDR:
            ea = ida_kernwin.get_screen_ea()
        export_current_function_clipboard(ea)
        return 1


class RankJsonAction(ida_kernwin.action_handler_t):
    def activate(self, ctx):
        rank_current_file_by_json()
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_ALWAYS


class RankClipboardAction(ida_kernwin.action_handler_t):
    def activate(self, ctx):
        rank_current_file_by_clipboard()
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_ALWAYS


class PopupHooks(ida_kernwin.UI_Hooks):
    def finish_populating_widget_popup(self, widget, popup):
        widget_type = ida_kernwin.get_widget_type(widget)
        pseudocode_type = getattr(ida_kernwin, "BWN_PSEUDOCODE", None)
        if widget_type == ida_kernwin.BWN_DISASM or (pseudocode_type is not None and widget_type == pseudocode_type):
            ea = ida_kernwin.get_screen_ea()
            if ida_funcs.get_func(ea) is not None:
                ida_kernwin.attach_action_to_popup(widget, popup, ACTION_EXPORT_JSON, POPUP_EXPORT_MENU)
                ida_kernwin.attach_action_to_popup(widget, popup, ACTION_EXPORT_CLIPBOARD, POPUP_EXPORT_MENU)


class DeepFuncSimilarPlugin(idaapi.plugin_t):
    flags = idaapi.PLUGIN_KEEP
    comment = "函数相似度导出与匹配"
    help = "导出当前函数 JSON，并按相似度匹配当前 IDB 内的函数"
    wanted_name = PLUGIN_NAME
    wanted_hotkey = ""

    def init(self):
        self.hooks = PopupHooks()
        ida_kernwin.register_action(ida_kernwin.action_desc_t(
            ACTION_EXPORT_JSON,
            "导出为 JSON...",
            ExportJsonAction(),
            "",
            "导出当前函数特征到 JSON 文件",
            -1,
        ))
        ida_kernwin.register_action(ida_kernwin.action_desc_t(
            ACTION_EXPORT_CLIPBOARD,
            "导出到剪贴板",
            ExportClipboardAction(),
            "",
            "导出当前函数特征 JSON 到剪贴板",
            -1,
        ))
        ida_kernwin.register_action(ida_kernwin.action_desc_t(
            ACTION_RANK_JSON,
            "由 JSON 匹配...",
            RankJsonAction(),
            "",
            "选择目标函数 JSON 并匹配当前 IDB 的所有函数",
            -1,
        ))
        ida_kernwin.register_action(ida_kernwin.action_desc_t(
            ACTION_RANK_CLIPBOARD,
            "由剪贴板匹配...",
            RankClipboardAction(),
            "",
            "从剪贴板读取目标函数 JSON 并匹配当前 IDB 的所有函数",
            -1,
        ))
        ida_kernwin.attach_action_to_menu(MENU_RANK_JSON, ACTION_RANK_JSON, ida_kernwin.SETMENU_APP)
        ida_kernwin.attach_action_to_menu(MENU_RANK_CLIPBOARD, ACTION_RANK_CLIPBOARD, ida_kernwin.SETMENU_APP)
        self.hooks.hook()
        ida_kernwin.msg("[DeepFuncSimilar] 已加载。模型: %s\n" % model_path())
        return idaapi.PLUGIN_KEEP

    def run(self, arg):
        rank_current_file_by_json()

    def term(self):
        try:
            self.hooks.unhook()
        except Exception:
            pass
        try:
            ida_kernwin.detach_action_from_menu(MENU_RANK_JSON, ACTION_RANK_JSON)
            ida_kernwin.detach_action_from_menu(MENU_RANK_CLIPBOARD, ACTION_RANK_CLIPBOARD)
        except Exception:
            pass
        ida_kernwin.unregister_action(ACTION_EXPORT_JSON)
        ida_kernwin.unregister_action(ACTION_EXPORT_CLIPBOARD)
        ida_kernwin.unregister_action(ACTION_RANK_JSON)
        ida_kernwin.unregister_action(ACTION_RANK_CLIPBOARD)


def PLUGIN_ENTRY():
    return DeepFuncSimilarPlugin()
