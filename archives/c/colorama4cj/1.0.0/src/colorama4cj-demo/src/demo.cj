// colorama4cj-demo: 端到端功能验证
// 上游对应: colorama demos (demos.py / demos.sh)
// 移植说明: 验证 Fore/Back/Style/Cursor 颜色生成 + init 初始化流程

package colorama4cj_demo
import colorama4cj_ansi.*
import colorama4cj_initialise.*

main(): Int64 {
    println("--- colorama4cj demo ---")

    // 初始化 (对应上游 init())
    initConsole()

    // 前景色演示 (对应上游 Fore.RED + 'text')
    println("Foreground colors:")
    println("  " + ForeColor.Red.chars()   + "Red"    + StyleCode.ResetAll.chars())
    println("  " + ForeColor.Green.chars() + "Green"  + StyleCode.ResetAll.chars())
    println("  " + ForeColor.Blue.chars()  + "Blue"   + StyleCode.ResetAll.chars())
    println("  " + ForeColor.Yellow.chars() + "Yellow" + StyleCode.ResetAll.chars())
    println("  " + ForeColor.Cyan.chars()  + "Cyan"   + StyleCode.ResetAll.chars())
    println("  " + ForeColor.Magenta.chars() + "Magenta" + StyleCode.ResetAll.chars())
    println("  " + ForeColor.White.chars()  + "White"  + StyleCode.ResetAll.chars())
    println("  " + ForeColor.Black.chars()  + "Black"  + StyleCode.ResetAll.chars())

    // 亮色演示 (对应上游 Fore.LIGHTRED_EX 等)
    println("Light foreground:")
    println("  " + ForeColor.LightRedEx.chars()   + "LightRed"     + StyleCode.ResetAll.chars())
    println("  " + ForeColor.LightGreenEx.chars() + "LightGreen"   + StyleCode.ResetAll.chars())
    println("  " + ForeColor.LightBlueEx.chars()  + "LightBlue"    + StyleCode.ResetAll.chars())

    // 背景色演示 (对应上游 Back.GREEN + 'text')
    println("Background colors:")
    println("  " + BackColor.Red.chars()   + " " + "RedBg"     + StyleCode.ResetAll.chars())
    println("  " + BackColor.Green.chars() + " " + "GreenBg"   + StyleCode.ResetAll.chars())
    println("  " + BackColor.Blue.chars()  + " " + "BlueBg"    + StyleCode.ResetAll.chars())

    // 样式演示 (对应上游 Style.BRIGHT / DIM)
    println("Styles:")
    println("  " + StyleCode.Bright.chars()     + "Bright"     + StyleCode.ResetAll.chars())
    println("  " + StyleCode.Dim.chars()      + "Dim"      + StyleCode.ResetAll.chars())
    println("  " + StyleCode.Normal.chars()   + "Normal"   + StyleCode.ResetAll.chars())

    // 光标控制演示 (对应上游 Cursor.UP / POS 等)
    println("Cursor control:")
    println("  UP1="    + cursorUp(n: 1))
    println("  DOWN2="  + cursorDown(n: 2))
    println("  POS="    + cursorPos(x: 1, y: 1))

    // 工具函数演示 (对应上游 set_title / clear_screen / clear_line)
    println("Utilities:")
    println("  setTitle=" + setTitle("colorama4cj"))
    println("  clearScreen=" + clearScreen())
    println("  clearLine="   + clearLine())

    // 反初始化
    deinit()
    println("--- demo done ---")
    return 0
}
