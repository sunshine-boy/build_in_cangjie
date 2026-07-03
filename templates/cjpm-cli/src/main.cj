// mycli - CLI 入口
package mycli

import std.console.*

main(): Int64 {
    let args = Console.read()
    println("hello from mycli, args: ${args}")
    return 0
}
