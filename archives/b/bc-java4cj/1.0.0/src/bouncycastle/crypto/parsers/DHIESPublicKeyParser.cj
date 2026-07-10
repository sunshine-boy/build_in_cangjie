// DHIESPublicKeyParser.cj — 自动翻译
// 源: org.bouncycastle.crypto.parsers.DHIESPublicKeyParser
// 模块: bouncycastle::crypto::parsers

use bouncycastle::crypto::KeyParser
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::DHParameters
use bouncycastle::crypto::params::DHPublicKeyParameters
use bouncycastle::util::io::Streams
use std::io
use std::math

class DHIESPublicKeyParser {

    public func readKey(stream: InputStream): AsymmetricKeyParameter {
    let V: Array<Int8> = Array<Int8>((dhParams.getP().bitLength() + 7) / 8)
    Streams.readFully(stream, V, 0, V.size)
    return new DHPublicKeyParameters(BigInt(1, V), dhParams)
    }

}