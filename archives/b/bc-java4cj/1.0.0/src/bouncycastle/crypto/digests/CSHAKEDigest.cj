// CSHAKEDigest.cj — 自动翻译
// 源: org.bouncycastle.crypto.digests.CSHAKEDigest
// 模块: bouncycastle::crypto::digests

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::util::Arrays
use bouncycastle::util::Memoable

class CSHAKEDigest {

    public func copyIn(source: CSHAKEDigest) {
    super.copyIn(source)
    this.diff = Arrays.clone(source.diff)
    }

    public func diffPadAndAbsorb() {
    let blockSize: Int64 = rate / 8
    absorb(diff, 0, diff.size)
    let delta: Int64 = diff.size % blockSize
    // only add padding if needed
    if needed        if (delta != 0)        {
            int required = blockSize - delta;

            while (required > padding.size)
            {
                absorb(padding, 0, padding.size);
                required -= padding.size;
            }

            absorb(padding, 0, required);
        }
    }

    public func encodeString(str: Array<Int8>): Array<Int8> {
    if (str == null || str.size == 0)        {
            return XofUtils.leftEncode(0) {
    }
    return Arrays.concatenate(XofUtils.leftEncode(str.size * 8L), str)
    }

    public func getAlgorithmName(): String {
    return "CSHAKE" + fixedOutputLength
    }

    public func doOutput(out: Array<Int8>, outOff: Int64, outLen: Int64): Int64 {
    if (diff != null)        {
            if (!squeezing)
            {
                absorbBits(0x00, 2);
            }

            squeeze(out, outOff, ((long)outLen) * 8) {
        ;

            return outLen
    }
    else        {
            return super.doOutput(out, outOff, outLen);
        }
    }

    public func reset() {
    super.reset()
    if (diff != null)        {
            diffPadAndAbsorb() {
    }
    }

    public func getEncodedState(): Array<Int8> {
    let sha3StateLength: Int64 = state.size * 8 + dataQueue.size + 12 + 2
    var encState: Array<Int8>
    if (diff == null)        {
            encState = new byte[sha3StateLength];
            super.getEncodedState(encState) {
    }
    else        {
            encState = new byte[sha3StateLength + diff.size];
            super.getEncodedState(encState);
            Array::copyOf(diff,  diff.size);
        }
    return encState
    }

    public func copy(): Memoable {
    return CSHAKEDigest(this)
    }

}