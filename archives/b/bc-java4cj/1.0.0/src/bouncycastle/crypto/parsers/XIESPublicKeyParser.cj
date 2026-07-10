// XIESPublicKeyParser.cj — 自动翻译
// 源: org.bouncycastle.crypto.parsers.XIESPublicKeyParser
// 模块: bouncycastle::crypto::parsers

use bouncycastle::crypto::KeyParser
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::X25519PublicKeyParameters
use bouncycastle::crypto::params::X448PublicKeyParameters
use bouncycastle::util::io::Streams
use std::io

class XIESPublicKeyParser {

    public func readKey(stream: InputStream): AsymmetricKeyParameter {
    let size: Int64 = (if(isX25519) { 32 } else { 56 })
    let V: Array<Int8> = Array<Int8>(size)
    Streams.readFully(stream, V, 0, V.size)
    // cast due to JVM compatibility
    (if(atibility        return isX25519) { (X25519PublicKeyParameters(V, 0) as AsymmetricKeyParameter) } else { (X448PublicKeyParameters(V, 0) as AsymmetricKeyParameter) })
    }

}