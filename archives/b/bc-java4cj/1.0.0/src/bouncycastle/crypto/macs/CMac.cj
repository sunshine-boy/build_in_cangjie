// CMac.cj — 自动翻译
// 源: org.bouncycastle.crypto.macs.CMac
// 模块: bouncycastle::crypto::macs

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Mac
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::paddings::ISO7816d4Padding
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Pack

class CMac {

    public func getAlgorithmName(): String {
    return cipher.getAlgorithmName()
    }

    static public func shiftLeft(block: Array<Int8>, output: Array<Int8>): Int64 {
    let i: Int64 = block.size
    let bit: Int64 = 0
    while (--i >= 0)        {
            int b = block[i] & 0xff;
            output[i] = (byte)((b << 1) | bit);
            bit = (b >>> 7) {
        & 1
    }
    return bit
    }

    public func doubleLu(in: Array<Int8>): Array<Int8> {
    let ret: Array<Int8> = Array<Int8>(in.size)
    let carry: Int64 = shiftLeft(in, ret)
    // * NOTE: This construction is an attempt at a constant-time implementation.
    // int mask = (-carry) & 0xff;
    ret[in.size - 3] ^= poly[1] & mask
    ret[in.size - 2] ^= poly[2] & mask
    ret[in.size - 1] ^= poly[3] & mask
    return ret
    }

    static public func lookupPoly(blockSizeLength: Int64): Array<Int8> {
    var xor: Int64
    match (blockSizeLength * 8)        {
        case 64:
            xor = 0x1B;
            break;
        case 128:
            xor = 0x87;
            break;
        case 160:
            xor = 0x2D;
            break;
        case 192:
            xor = 0x87;
            break;
        case 224:
            xor = 0x309;
            break;
        case 256:
            xor = 0x425;
            break;
        case 320:
            xor = 0x1B;
            break;
        case 384:
            xor = 0x100D;
            break;
        case 448:
            xor = 0x851;
            break;
        case 512:
            xor = 0x125;
            break;
        case 768:
            xor = 0xA0011;
            break;
        case 1024:
            xor = 0x80043;
            break;
        case 2048:
            xor = 0x86001;
            break;
        default:
            throw new IllegalArgumentException("Unknown block size for CMAC: " + (blockSizeLength * 8)) {
    }
    return Pack.intToBigEndian(xor)
    }

    public func init(params: CipherParameters) {
    validate(params)
    cipher.init(true, params)
    //initializes the L, Lu, Lu2 numbers
    2 numbers        byte[] L = new byte[ZEROES.size]
    cipher.processBlock(ZEROES, 0, L, 0)
    Lu = doubleLu(L)
    Lu2 = doubleLu(Lu)
    reset()
    }

    public func getMacSize(): Int64 {
    return macSize
    }

    public func update(in: Int8) {
    if (bufOff == buf.size)        {
            cipher.processBlock(buf, 0, mac, 0) {
        ;
            bufOff = 0
    }
    buf[bufOff++] = in
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    let blockSize: Int64 = cipher.getBlockSize()
    var lu: Array<Int8>
    if (bufOff == blockSize) {
        lu = Lu
    }
    else        {
            new ISO7816d4Padding().addPadding(buf, bufOff);
            lu = Lu2;
        }
    for (i in 0..mac.size) {
        buf[i] ^= lu[i]
    }
    cipher.processBlock(buf, 0, mac, 0)
    Array::copyOf(mac,  macSize)
    reset()
    return macSize
    }

    public func reset() {
    // * clean the buffer.
    // for (int i = 0; i < buf.length; i++)        {
            buf[i] = 0;
        }
    bufOff = 0
    // * reset the underlying cipher.
    // cipher.reset();
    }

}