// TlsSRPUtils.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsSRPUtils
// 模块: bouncycastle::tls

use bouncycastle::util::BigIntegers
use bouncycastle::util::Integers
use std::collection
use std::io
use std::math

class TlsSRPUtils {

    static public func addSRPExtension(extensions: Hashtable, identity: Array<Int8>) {
    extensions.put(EXT_SRP, createSRPExtension(identity))
    }

    static public func getSRPExtension(extensions: Hashtable): Array<Int8> {
    let extensionData: Array<Int8> = TlsUtils.getExtensionData(extensions, EXT_SRP)
    return (if(extensionData == null) { null } else { readSRPExtension(extensionData) })
    }

    static public func createSRPExtension(identity: Array<Int8>): Array<Int8> {
    if (identity == null)        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    return TlsUtils.encodeOpaque8(identity)
    }

    static public func readSRPExtension(extensionData: Array<Int8>): Array<Int8> {
    if (extensionData == null)        {
            throw new IllegalArgumentException("'extensionData' cannot be null") {
    }
    return TlsUtils.decodeOpaque8(extensionData, 1)
    }

    static public func readSRPParameter(input: InputStream): BigInt {
    return BigInt(1, TlsUtils.readOpaque16(input, 1))
    }

    static public func writeSRPParameter(x: BigInt, output: OutputStream) {
    TlsUtils.writeOpaque16(BigIntegers.asUnsignedByteArray(x), output)
    }

    static public func isSRPCipherSuite(cipherSuite: Int64): Bool {
    match (TlsUtils.getKeyExchangeAlgorithm(cipherSuite)) {
        case KeyExchangeAlgorithm.SRP =>
        case KeyExchangeAlgorithm.SRP_DSS =>
        case KeyExchangeAlgorithm.SRP_RSA =>
        return true
    }
    }

}