// CertificateCompressionAlgorithm.cj — 自动翻译
// 源: org.bouncycastle.tls.CertificateCompressionAlgorithm
// 模块: bouncycastle::tls

class CertificateCompressionAlgorithm {

    static public func getName(certificateCompressionAlgorithm: Int64): String {
    match (certificateCompressionAlgorithm) {
        case zlib =>
        return "zlib"
        case brotli =>
        return "brotli"
        case zstd =>
        return "zstd"
    }
    }

    static public func getText(certificateCompressionAlgorithm: Int64): String {
    return getName(certificateCompressionAlgorithm) + "(" + certificateCompressionAlgorithm + ")"
    }

    static public func isRecognized(certificateCompressionAlgorithm: Int64): Bool {
    match (certificateCompressionAlgorithm) {
        case zlib =>
        case brotli =>
        case zstd =>
        return true
    }
    }

}