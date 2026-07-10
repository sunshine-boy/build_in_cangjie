// AEADCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.AEADCipher
// 模块: bouncycastle::crypto::modes

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::InvalidCipherTextException

class may {

    public func init(forEncryption: Bool, params: CipherParameters) {
    @link #doFinal(byte[], int)
    }

    public func getAlgorithmName(): String {
    @link #doFinal(byte[], int)
    }

    public func processAADByte(in: Int8) {
    @link #doFinal(byte[], int)
    }

    public func processAADBytes(in: Array<Int8>, inOff: Int64, len: Int64) {
    @link #doFinal(byte[], int)
    }

    public func processByte(in: Int8, out: Array<Int8>, outOff: Int64): Int64 {
    @link #doFinal(byte[], int)
    }

    public func processBytes(in: Array<Int8>, inOff: Int64, len: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    @link #doFinal(byte[], int)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    @link #doFinal(byte[], int)
    }

    public func getMac(): Array<Int8> {
    @link #doFinal(byte[], int)
    }

    public func getUpdateOutputSize(len: Int64): Int64 {
    @link #doFinal(byte[], int)
    }

}