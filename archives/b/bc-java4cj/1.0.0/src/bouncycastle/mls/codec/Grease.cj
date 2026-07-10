// Grease.cj — 自动翻译
// 源: org.bouncycastle.mls.codec.Grease
// 模块: bouncycastle::mls::codec

use std::collection

class Grease {

    static public func getGrease(): Int16 {
    let random: Random = Random()
    return grease[random.nextInt(15)]
    }

    static public func isGrease(type: Int16): Int16 {
    match (type)        {
        case 0x0A0A:
            return 0;
        case 0x1A1A:
            return 1;
        case 0x2A2A:
            return 2;
        case 0x3A3A:
            return 3;
        case 0x4A4A:
            return 4;
        case 0x5A5A:
            return 5;
        case 0x6A6A:
            return 6;
        case 0x7A7A:
            return 7;
        case (short)0x8A8A:
            return 8;
        case (short)0x9A9A:
            return 9;
        case (short)0xAAAA:
            return 10;
        case (short)0xBABA:
            return 11;
        case (short)0xCACA:
            return 12;
        case (short)0xDADA:
            return 13;
        case (short) {
    }
    }

}