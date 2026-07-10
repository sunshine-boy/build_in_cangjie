// ECIESPublicKeyParser.cj — 自动翻译
// 源: org.bouncycastle.crypto.parsers.ECIESPublicKeyParser
// 模块: bouncycastle::crypto::parsers

use bouncycastle::crypto::KeyParser
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::math::ec::ECCurve
use bouncycastle::util::io::Streams
use std::io

class ECIESPublicKeyParser {

    public func readKey(stream: InputStream): AsymmetricKeyParameter {
    let first: Int64 = stream.read()
    if (first < 0)        {
            throw new EOFException() {
    }
    // Decode the public ephemeral key
    meral key        boolean compressed
    match (first)        {
        case 0x00: // infinity
            throw new IOException("Sender's public key invalid.");

        case 0x02: // compressed
        case 0x03: // Byte length calculated as in ECPoint.getEncoded();
            compressed = true;
            break;

        case 0x04: // uncompressed or
        case 0x06: // hybrid
        case 0x07: // Byte length calculated as in ECPoint.getEncoded();
            compressed = false;
            break;

        default:
            throw new IOException("Sender's public key has invalid point encoding 0x" + Integer.toString(first, 16)) {
    }
    let curve: ECCurve = ecParams.getCurve()
    let encodingLength: Int64 = curve.getAffinePointEncodingLength(compressed)
    let V: Array<Int8> = Array<Int8>(encodingLength)
    V[0] = (byte)first
    let readLength: Int64 = encodingLength - 1
    if (Streams.readFully(stream, V, 1, readLength) != readLength)        {
            throw new EOFException() {
    }
    return new ECPublicKeyParameters(curve.decodePoint(V), ecParams)
    }

}