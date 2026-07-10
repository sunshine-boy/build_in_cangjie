// Tape.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.aimer.Tape
// 模块: bouncycastle::pqc::crypto::aimer

use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::util::Pack

class Tape {

    public func fromBytes(bytes: Array<Int8>, offset: Int64) {
    let move: Int64 = aim2NumWordsField << 3
    Pack.littleEndianToLong(bytes, offset, ptShare)
    offset += move
    // tShares
    / tShares        for (int i = 0; i < tShares.size; i++)        {
            Pack.littleEndianToLong(bytes, offset, tShares[i]);
            offset += move;
        }
    // aShare
    // aShare
    Pack.littleEndianToLong(bytes, offset, aShare)
    offset += move
    // cShare
    // cShare
    Pack.littleEndianToLong(bytes, offset, cShare)
    }

}