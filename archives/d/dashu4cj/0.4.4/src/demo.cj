// dashu4cj-demo: 端到端功能验证
// 覆盖: 大整数加减乘除/比较/字符串/浮点数/有理数

package dashu4cj

main(): Int64 {
    var pass = 0
    var fail = 0
    func check(name: String, cond: Bool): Unit {
        if (cond) { pass++; println("[PASS] ${name}") }
        else { fail++; println("[FAIL] ${name}") }
    }

    println("=== dashu4cj 功能验证 ===\n")

    // ─── UBig 基础 ──────────────────────────────────
    println("-- UBig --")
    let zero = UBig.zero()
    check("zero", zero.toStr() == "0")

    let one = UBig.fromU64(1)
    check("one", one.toStr() == "1")

    let a = UBig.fromStr("12345")
    check("fromStr 12345", a.toStr() == "12345")

    let b = UBig.fromStr("9999")
    let sum = a.add(b)
    check("12345+9999=22344", sum.toStr() == "22344")

    let diff = a.sub(b)
    check("12345-9999=2346", diff.toStr() == "2346")

    let prod = UBig.fromStr("100").mul(UBig.fromStr("200"))
    check("100*200=20000", prod.toStr() == "20000")

    let bigA = UBig.fromStr("1000000")
    let bigB = UBig.fromStr("999999")
    let bigSum = bigA.add(bigB)
    check("1000000+999999=1999999", bigSum.toStr() == "1999999")

    let (q, r) = UBig.fromStr("100").divMod(UBig.fromStr("30"))
    check("100/30 商=3", q.toStr() == "3")
    check("100/30 余=10", r.toStr() == "10")

    let pow2 = UBig.fromU64(2).pow(10)
    check("2^10=1024", pow2.toStr() == "1024")

    let cmp1 = UBig.fromStr("500").compareTo(UBig.fromStr("100"))
    check("500>100", cmp1 == 1)

    let cmp2 = UBig.fromStr("50").compareTo(UBig.fromStr("100"))
    check("50<100", cmp2 == -1)

    let cmp3 = UBig.fromStr("100").compareTo(UBig.fromStr("100"))
    check("100==100", cmp3 == 0)

    // ─── IBig ────────────────────────────────────────
    println("\n-- IBig --")
    let neg = IBig.fromStr("-12345")
    check("neg fromStr", neg.toStr() == "-12345")

    let pos = IBig.fromStr("6789")
    check("pos fromStr", pos.toStr() == "6789")

    let addSigned = neg.add(pos)
    check("-12345+6789=-5556", addSigned.toStr() == "-5556")

    let subSigned = pos.sub(neg)
    check("6789-(-12345)=19134", subSigned.toStr() == "19134")

    let negCmp = IBig.fromStr("-5").compareTo(IBig.fromStr("-3"))
    check("-5<-3", negCmp == -1)

    let absNeg = IBig.fromStr("-100").abs()
    check("abs(-100)=100", absNeg.toStr() == "100")

    let mulSigned = IBig.fromStr("-6").mul(IBig.fromStr("7"))
    check("-6*7=-42", mulSigned.toStr() == "-42")

    let powSigned = IBig.fromStr("-2").pow(3)
    check("(-2)^3=-8", powSigned.toStr() == "-8")

    // ─── FBig ────────────────────────────────────────
    println("\n-- FBig --")
    let fz = FBig.zero()
    check("fbig zero", fz.toStr() == "0.0")

    let f1 = FBig.fromI64(42)
    check("fbig from 42", f1.toStr() != "")

    let fsum = f1.add(FBig.fromI64(58))
    check("fbig 42+58=100", fsum.toStr() == "100e0")

    let fmul = FBig.fromI64(3).mul(FBig.fromI64(4))
    check("fbig 3*4=12", fmul.toStr() == "12e0")

    // ─── RBig ────────────────────────────────────────
    println("\n-- RBig --")
    let half = RBig.fromFrac(IBig.fromI64(1), IBig.fromI64(2))
    check("half=1/2", half.toStr() == "1/2")

    let third = RBig.fromFrac(IBig.fromI64(1), IBig.fromI64(3))
    let rsum = half.add(third)
    check("1/2+1/3=5/6", rsum.toStr() == "5/6")

    let rmul = half.mul(third)
    check("1/2*1/3=1/6", rmul.toStr() == "1/6")

    let rcmp = half.compareTo(third)
    check("1/2>1/3", rcmp == 1)

    // ─── 宏 ──────────────────────────────────────────
    println("\n-- Macros --")
    let m1 = ubig("999999999999")
    check("ubig macro 999999999999", m1.toStr() == "999999999999")

    let m2 = ibig("-123456789012345")
    check("ibig macro large neg", m2.toStr() == "-123456789012345")

    // ─── 大数运算综合 ────────────────────────────────
    println("\n-- 综合大数测试 --")
    let huge1 = UBig.fromStr("12345678901234567890")
    let huge2 = UBig.fromStr("98765432109876543210")
    let hugeSum = huge1.add(huge2)
    check("大数加法", hugeSum.toStr() == "111111111011111111100")

    let hugeProd = UBig.fromStr("1000000000000").mul(UBig.fromStr("2000000000000"))
    check("大数乘法 1e12*2e12=2e24", hugeProd.toStr() == "2000000000000000000000000")

    // ─── 汇总 ────────────────────────────────────────
    println("\n═══════════════════════════")
    println("  PASS: ${pass}  FAIL: ${fail}")
    println("═══════════════════════════")
    return if (fail == 0) { 0 } else { 1 }
}
