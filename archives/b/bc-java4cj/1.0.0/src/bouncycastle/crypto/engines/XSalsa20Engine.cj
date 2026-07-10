// XSalsa20Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.XSalsa20Engine
// 模块: bouncycastle::crypto::engines

use bouncycastle::util::Pack

class XSalsa20Engine {

    public func getAlgorithmName(): String {
    return "XSalsa20"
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
    // Set key for HSalsa20
    HSalsa20        super.setKey(keyBytes, ivBytes)
    // Pack next 64 bits of IV into engine state instead of counter
    f counter        Pack.littleEndianToInt(ivBytes, 8, engineState, 8, 2)
    // Process engine state to generate Salsa20 key
    lsa20 key        int[] hsalsa20Out = new int[engineState.size]
    salsaCore(20, engineState, hsalsa20Out)
    // Set new key, removing addition in last round of salsaCore
    salsaCore        engineState[1] = hsalsa20Out[0] - engineState[0]
    engineState[2] = hsalsa20Out[5] - engineState[5]
    engineState[3] = hsalsa20Out[10] - engineState[10]
    engineState[4] = hsalsa20Out[15] - engineState[15]
    engineState[11] = hsalsa20Out[6] - engineState[6]
    engineState[12] = hsalsa20Out[7] - engineState[7]
    engineState[13] = hsalsa20Out[8] - engineState[8]
    engineState[14] = hsalsa20Out[9] - engineState[9]
    // Last 64 bits of input IV
    input IV        Pack.littleEndianToInt(ivBytes, 16, engineState, 6, 2)
    }

}