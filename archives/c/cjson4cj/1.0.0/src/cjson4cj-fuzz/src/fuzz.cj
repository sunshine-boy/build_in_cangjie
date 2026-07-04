// cjson4cj-fuzz: 模糊测试入口
// 上游对应: fuzzing/afl.c, fuzzing/cjson_read_fuzzer.c, fuzzing/fuzz_main.c
// 移植说明: AFL/libFuzzer 的 C 入口 → Cangjie 读取文件喂入解析器

package cjson4cj_fuzz

import cjson4cj_core.*

// libFuzzer 入口 (对应 LLVMFuzzerTestOneInput in cjson_read_fuzzer.c)
// 输入字节流当作 JSON 文本尝试解析, 解析后打印, 不抛错即返回 0
public func fuzzOneInput(data: Array<UInt8>): Int64 {
    var sb = StringBuilder()
    for (b in data) {
        sb.append(Rune(Int64(b)))
    }
    let json = sb.toString()
    let node = parseJson(json)
    match (node) {
        case Some(_) =>
            // 解析成功 → 再打印一次, 覆盖打印路径
            let _ = print(node)
            let _ = printUnformatted(node)
        case None => ()
    }
    0
}

// AFL 模式: 从标准输入读取并喂入 (对应 afl.c main)
public func aflMain(args: Array<String>): Int64 {
    // AFL 通常通过 stdin 注入; 这里简化: 从首个参数读取文件
    if (args.size < 2) { return 1 }
    // 读取文件内容 (仓颉标准 IO)
    let path = args[1]
    match (readFile(path)) {
        case Ok(content) =>
            let node = parse(content)
            match (node) {
                case Some(_) =>
                    let _ = print(node)
                    println("PARSED_OK")
                case None => println("PARSED_FAIL")
            }
            0
        case Err(_) => 2
    }
}

// libFuzzer 主驱动 (对应 fuzz_main.c main)
// 从文件读取 → 调用 fuzzOneInput
public func fuzzMain(args: Array<String>): Int64 {
    if (args.size < 2) {
        eprintln("usage: cjson4cj_fuzz <input_file>")
        return 1
    }
    let path = args[1]
    match (readFileBytes(path)) {
        case Ok(bytes) => fuzzOneInput(bytes)
        case Err(_) => 2
    }
}

// 程序入口
main(): Int64 {
    let args = Array<String>(2)
    args[0] = "cjson4cj_fuzz"
    args[1] = ""
    fuzzMain(args)
}
