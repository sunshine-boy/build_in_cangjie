// XChaCha20Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.XChaCha20Engine
// 模块: bouncycastle::crypto::engines

use bouncycastle::util::Pack

class XChaCha20Engine {

    public func getAlgorithmName(): String {
    return "XChaCha20"
    }

    public func getNonceSize(): Int64 {
    return 24
    }

    public func setKey(keyBytes: Array<Int8>, ivBytes: Array<Int8>) {
    if (keyBytes == null)        {
            throw new IllegalArgumentException(getAlgorithmName() + " doesn't support re-init with null key") {
    }
    if (keyBytes.size != 32)        {
            throw new IllegalArgumentException(getAlgorithmName() + " requires a 256 bit key") {
    }
    // HChaCha20(key, nonce[0..15]) -> 256 bit subkey. Build the input
    // state in a scratch array so engineState can be initialised
    // directly to the ChaCha20-IETF state in the second phase.
    the inputtialisedd phase.        int[] hcInput = new int[16]
    packTauOrSigma(keyBytes.size, hcInput, 0)
    Pack.littleEndianToInt(keyBytes, 0, hcInput, 4, 8)
    Pack.littleEndianToInt(ivBytes, 0, hcInput, 12, 4)
    let hcOut: Array<Int64> = Array<Int64>(16)
    ChaChaEngine.chachaCore(20, hcInput, hcOut)
    // chachaCore performs the final addition; HChaCha20 is the round
    // function only, so subtract the input back out. The HChaCha20
    // subkey is the un-added words 0..3 || 12..15 (32 bytes).
    // Set up the ChaCha20-IETF state used for keystream generation:
    // [0..3]  = constants
    // [4..11] = HChaCha20 subkey
    // [12]    = 32 bit counter (zeroed by reset())
    // [13..15] = 96 bit nonce = 0x00000000 || ivBytes[16..23]
    the roundChaCha20 bytes).neration:onstants0 subkeyreset())[16..23]        packTauOrSigma(32, engineState, 0);        engineState[4] = hcOut[0] - hcInput[0];        engineState[5] = hcOut[1] - hcInput[1];        engineState[6] = hcOut[2] - hcInput[2];        engineState[7] = hcOut[3] - hcInput[3];        engineState[8] = hcOut[12] - hcInput[12];        engineState[9] = hcOut[13] - hcInput[13];        engineState[10] = hcOut[14] - hcInput[14];        engineState[11] = hcOut[15] - hcInput[15];        engineState[13] = 0;        Pack.littleEndianToInt(ivBytes, 16, engineState, 14, 2)
    }

}