// colorama4cj-ansitowin32: AnsiToWin32 流代理 + 转换器
// 上游对应: colorama/ansitowin32.py
// 移植说明: Python re 正则 → Cangjie 手写状态机 (cj 1.0.5 无 regex 标准库); Tuple → struct

package colorama4cj_ansitowin32
import std.convert.*
import colorama4cj_winterm.*
import colorama4cj_win32.*

// CSI 匹配结果 (替代 Python Tuple<Int, Int, String, Rune>)
public struct CsiMatch {
    let start: Int64
    let end: Int64
    let paramString: String
    let command: Rune
    public init(start: Int64, end: Int64, paramString: String, command: Rune) {
        this.start = start; this.end = end; this.paramString = paramString; this.command = command
    }
}

// OSC 匹配结果 (替代 Python Tuple<Int, Int, String>)
public struct OscMatch {
    let start: Int64
    let end: Int64
    let paramString: String
    public init(start: Int64, end: Int64, paramString: String) {
        this.start = start; this.end = end; this.paramString = paramString
    }
}

// ANSI 解析器 (仓颉 1.0.5 无正则标准库, 手写最小状态机)
public class AnsiParser {
    public init() {}

    // 从 text 的 off 偏移起尝试匹配一个 CSI 序列: ESC [ (digits/;) letter
    public func matchCsi(text: String, off: Int64): Option<CsiMatch> {
        let runes: Array<Rune> = text.toRuneArray()
        var i = off
        if (i >= runes.size) { return None<CsiMatch> }
        // CSI = ESC [  (\u{1B} \u{5B})
        if (!(runes[i] == r"\u{1B}" && i + 1 < runes.size && runes[i + 1] == r"[")) {
            return None<CsiMatch>
        }
        i = i + 2
        // 参数部分: 数字与分号
        let paramStart = i
        while (i < runes.size) {
            let r = runes[i]
            if ((r >= r"0" && r <= r"9") || r == r";") {
                i = i + 1
            } else { break }
        }
        let paramString = String(runes[paramStart..i])
        // 命令字母
        if (i >= runes.size) { return None<CsiMatch> }
        let command = runes[i]
        if (!((command >= r"a" && command <= r"z") ||
              (command >= r"A" && command <= r"Z"))) { return None<CsiMatch> }
        i = i + 1
        return Some<CsiMatch>(CsiMatch(off, i, paramString, command))
    }

    // 从 text 的 off 偏移起尝试匹配一个 OSC 序列: ESC ] (anything) BEL
    public func matchOsc(text: String, off: Int64): Option<OscMatch> {
        let runes: Array<Rune> = text.toRuneArray()
        var i = off
        if (i >= runes.size) { return None<OscMatch> }
        // OSC = ESC ]  (\u{1B} \u{5D})
        if (!(runes[i] == r"\u{1B}" && i + 1 < runes.size && runes[i + 1] == r"]")) {
            return None<OscMatch>
        }
        i = i + 2
        let paramStart = i
        while (i < runes.size) {
            if (runes[i] == r"\u{07}") {  // BEL
                let paramString = String(runes[paramStart..i])
                return Some<OscMatch>(OscMatch(off, i + 1, paramString))
            }
            i = i + 1
        }
        return None<OscMatch>
    }
}

// 流包装器 (对应上游 StreamWrapper)
// 非 Windows 平台仅做透明转发; Windows 平台拦截 write 做转换
public class StreamWrapper {
    let wrappedName: String   // 被包装流名 (仓颉 1.0.5 无 sys.stdout 引用, 用名约定)
    let convertor: AnsiToWin32

    public init(wrappedName: String, convertor: AnsiToWin32) {
        this.wrappedName = wrappedName
        this.convertor = convertor
    }

    // 写入文本 (对应上游 write)
    public func write(text: String): Unit {
        convertor.write(text)
    }

    // 刷新 (对应上游 flush)
    public func flush(): Unit {}

    // 是否 tty (对应上游 isatty); 非 Windows 平台无 sys 流绑定, 暂返回 false
    public func isatty(): Bool { return false }

    // 是否已关闭 (对应上游 closed)
    public func closed(): Bool { return false }
}

// AnsiToWin32 转换器 (对应上游 AnsiToWin32 类)
public class AnsiToWin32 {
    let wrappedName: String
    let autoreset: Bool
    let strip: Bool
    let convert: Bool
    let parser: AnsiParser
    let winTerm: Option<WinTerm>
    var stream: Option<StreamWrapper> = None   // 先占 None, init 末尾再绑定

    public init(wrappedName: String, convert!: Option<Bool> = None,
                strip!: Option<Bool> = None, autoreset!: Bool = false) {
        this.wrappedName = wrappedName
        this.autoreset = autoreset
        this.parser = AnsiParser()
        // 非 Windows 平台转换与剥离均置 false (与上游默认一致)
        let needConv = winapiTest()
        // 仓颉 Option 无 getOrElse, 用 match 解包
        this.convert = match (convert) { case Some(v) => v; case None => needConv }
        this.strip = match (strip) { case Some(v) => v; case None => needConv }
        this.winTerm = wintermInstance()
        // 所有 let 成员初始化后, 再绑定含 this 的 StreamWrapper
        this.stream = Some(StreamWrapper(wrappedName, this))
    }

    // 是否需要包装 (对应上游 should_wrap)
    public func shouldWrap(): Bool {
        return convert || strip || autoreset
    }

    // 写入文本 (对应上游 write)
    public func write(text: String): Unit {
        if (strip || convert) {
            writeAndConvert(text)
        }
        if (autoreset) {
            resetAll()
        }
    }

    // 重置所有 (对应上游 reset_all)
    public func resetAll(): Unit {
        // 非 Windows 平台无操作 (上游 convert=false 时写 RESET_ALL 到流, 这里省略以避依赖)
    }

    // 写入并转换 (对应上游 write_and_convert)
    public func writeAndConvert(text: String): Unit {
        // 非 Windows 平台 strip/convert 均 false, 不会进入此路径
        // Windows 平台待启用后实现正则扫描与 win32 调用
    }
}

// 全局解析工具: 提取 CSI 参数串中的数字列表 (对应上游 extract_params)
public func extractParams(command: Rune, paramString: String): Array<Int64> {
    if (paramString.isEmpty()) {
        // 默认值
        if (command == r"J" || command == r"K" || command == r"m") {
            return [0]
        } else if (command == r"A" || command == r"B" ||
                   command == r"C" || command == r"D") {
            return [1]
        }
        return []
    }
    let parts = paramString.split(";")
    // 仓颉 1.0.5 泛型构造 Array<T>(size, repeat!:) 解析有缺陷 (报 unclosed delimiter)
    // 用字面量 [] + concat 绕开动态扩容
    var result: Array<Int64> = []
    for (p in parts) {
        if (p.isEmpty()) { continue }
        let parsed = Int64.tryParse(p)
        match (parsed) {
            case Some(x) => result = result.concat([x])
            case None => ()
        }
    }
    return result
}
