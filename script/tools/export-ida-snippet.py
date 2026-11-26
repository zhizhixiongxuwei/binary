"""Export an IDA selection or the function under the cursor as native-profile-v1 JSONL."""

import json

import ida_bytes
import ida_funcs
import ida_gdl
import ida_ida
import ida_kernwin
import ida_nalt
import ida_ua
import idautils


MAX_BLOCKS = 512
MAX_SUCCESSORS = 32
MAX_INSTRUCTIONS = 4096


def language_id():
    processor = (ida_ida.inf_get_procname() or "unknown").lower()
    bits = 64 if ida_ida.inf_is_64bit() else 16 if ida_ida.inf_is_16bit() else 32
    if processor == "metapc":
        processor = "x86"
    elif processor == "arm" and bits == 64:
        processor = "AARCH64"
    return f"{processor}:{'BE' if ida_ida.inf_is_be() else 'LE'}:{bits}:default"


def instructions(start, end, limit):
    result = []
    for address in idautils.Heads(start, end):
        if not ida_bytes.is_code(ida_bytes.get_full_flags(address)):
            continue
        mnemonic = ida_ua.print_insn_mnem(address)
        length = ida_bytes.get_item_size(address)
        if not mnemonic or length <= 0:
            continue
        if len(result) == limit:
            return result, True
        result.append({"address": f"{address:x}", "mnemonic": mnemonic, "length": length})
    return result, False


def select_record():
    selected, start, end = ida_kernwin.read_range_selection(None)
    if selected and start < end:
        listing, partial = instructions(start, end, MAX_INSTRUCTIONS)
        return {
            "type": "function", "name": "IDA selection", "entry": f"{start:x}",
            "blocks": [{"start": f"{start:x}", "successors": [], "instructions": listing}],
            "partial": partial,
        }

    function = ida_funcs.get_func(ida_kernwin.get_screen_ea())
    if function is None:
        raise ValueError("Select disassembly instructions or move the cursor inside a function.")
    result = {
        "type": "function", "name": ida_funcs.get_func_name(function.start_ea) or "IDA function",
        "entry": f"{function.start_ea:x}", "blocks": [], "partial": False,
    }
    available = MAX_INSTRUCTIONS
    for block in sorted(ida_gdl.FlowChart(function), key=lambda item: item.start_ea):
        if len(result["blocks"]) == MAX_BLOCKS or available == 0:
            result["partial"] = True
            break
        listing, partial = instructions(block.start_ea, block.end_ea, available)
        available -= len(listing)
        successors = [f"{item.start_ea:x}" for item in block.succs()]
        result["partial"] |= partial or len(successors) > MAX_SUCCESSORS
        result["blocks"].append({
            "start": f"{block.start_ea:x}", "successors": successors[:MAX_SUCCESSORS],
            "instructions": listing,
        })
    return result


def main():
    try:
        function = select_record()
        if sum(len(block["instructions"]) for block in function["blocks"]) < 3:
            raise ValueError("Select at least three decoded instructions.")
        destination = ida_kernwin.ask_file(True, "*.jsonl", "Export BinaryScan comparison snippet")
        if not destination:
            return
        records = [
            {"type": "header", "version": "native-profile-v1", "languageId": language_id(),
             "compilerSpecId": "ida", "imageBase": f"{ida_nalt.get_imagebase():x}"},
            function,
            {"type": "summary", "functionCount": 1, "partial": function["partial"],
             "diagnostics": ["function_detail_incomplete"] if function["partial"] else []},
        ]
        payload = "".join(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n" for record in records)
        with open(destination, "x", encoding="utf-8") as output:
            output.write(payload)
        print(f"BinaryScan snippet exported to {destination}")
    except (OSError, ValueError) as error:
        ida_kernwin.warning(f"BinaryScan export: {error}")


if __name__ == "__main__":
    main()
