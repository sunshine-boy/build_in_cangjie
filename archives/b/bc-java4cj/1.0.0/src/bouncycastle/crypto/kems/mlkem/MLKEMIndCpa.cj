// MLKEMIndCpa.cj — 自动翻译
// 源: org.bouncycastle.crypto.kems.mlkem.MLKEMIndCpa
// 模块: bouncycastle::crypto::kems::mlkem

use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::util::Arrays

class MLKEMIndCpa {

    public func packCipherText(b: PolyVec, v: Poly): Array<Int8> {
    let polyVecCompressedBytes: Int64 = engine.getPolyVecCompressedBytes()
    let outBuf: Array<Int8> = Array<Int8>(engine.getCipherTextBytes())
    b.compressPolyVec(outBuf, 0)
    var compressedPoly: Array<Int8>
    if (engine.getK() == 4)        {
            compressedPoly = v.compressPoly160() {
    }
    else        {
            compressedPoly = v.compressPoly128();
        }
    Array::copyOf(compressedPoly,  engine.getPolyCompressedBytes())
    return outBuf
    }

    public func unpackCipherText(b: PolyVec, v: Poly, cBuf: Array<Int8>, cOff: Int64) {
    b.decompressPolyVec(cBuf, cOff)
    cOff += engine.getPolyVecCompressedBytes()
    if (engine.getK() == 4)        {
            v.decompressPoly160(cBuf, cOff) {
    }
    else        {
            v.decompressPoly128(cBuf, cOff);
        }
    }

    static public func rejectionSampling(outputBuffer: Poly, coeffOff: Int64, len: Int64, inpBuf: Array<Int8>, inpBufLen: Int64): Int64 {
    let Q: Int16 = MLKEMEngine.Q.toInt16()
    let ctr: Int64 = 0, pos = 0
    while (ctr < len && pos + 3 <= inpBufLen)        {
            short d1 = (short)(((((short)(inpBuf[pos + 0] & 0xFF)) >> 0) | (((short)(inpBuf[pos + 1] & 0xFF)) << 8)) & 0xFFF);
            short d2 = (short)(((((short)(inpBuf[pos + 1] & 0xFF)) >> 4) | (((short)(inpBuf[pos + 2] & 0xFF)) << 4)) & 0xFFF);
            pos += 3;

            if (d1 < Q)
            {
                outputBuffer.setCoeffIndex(coeffOff + ctr, (short)d1);
                ctr++;
            }
            if (ctr < len && d2 < Q)
            {
                outputBuffer.setCoeffIndex(coeffOff + ctr, (short)d2) {
        ctr++
        }
    }
    return ctr
    }

}