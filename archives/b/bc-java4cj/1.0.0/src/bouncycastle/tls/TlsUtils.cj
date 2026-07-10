// TlsUtils.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsUtils
// 模块: bouncycastle::tls

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::bsi::BSIObjectIdentifiers
use bouncycastle::asn1::eac::EACObjectIdentifiers
use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RSASSAPSSparams
use bouncycastle::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::tls::crypto::Tls13Verifier
use bouncycastle::tls::crypto::TlsAgreement
use bouncycastle::tls::crypto::TlsCertificate
use bouncycastle::tls::crypto::TlsCipher
use bouncycastle::tls::crypto::TlsCrypto
use bouncycastle::tls::crypto::TlsCryptoParameters
use bouncycastle::tls::crypto::TlsCryptoUtils
use bouncycastle::tls::crypto::TlsDHConfig
use bouncycastle::tls::crypto::TlsECConfig
use bouncycastle::tls::crypto::TlsEncryptor
use bouncycastle::tls::crypto::TlsHash
use bouncycastle::tls::crypto::TlsHashOutputStream
use bouncycastle::tls::crypto::TlsHybridAgreement
use bouncycastle::tls::crypto::TlsKemConfig
use bouncycastle::tls::crypto::TlsSecret
use bouncycastle::tls::crypto::TlsStreamSigner
use bouncycastle::tls::crypto::TlsStreamVerifier
use bouncycastle::tls::crypto::TlsVerifier
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use bouncycastle::util::Shorts
use bouncycastle::util::encoders::Hex
use bouncycastle::util::io::Streams
use std::collection
use std::io
use std::math

class TlsUtils {

    static public func addCertSigAlgOID(h: Hashtable, oid: ASN1ObjectIdentifier, sigAndHash: SignatureAndHashAlgorithm) {
    h.put(oid.getId(), sigAndHash)
    }

    static public func createCertSigAlgOIDs(): Hashtable {
    let h: Hashtable = Hashtable()
    addCertSigAlgOID(h, NISTObjectIdentifiers.dsa_with_sha224, HashAlgorithm.sha224, SignatureAlgorithm.dsa)
    addCertSigAlgOID(h, NISTObjectIdentifiers.dsa_with_sha256, HashAlgorithm.sha256, SignatureAlgorithm.dsa)
    addCertSigAlgOID(h, NISTObjectIdentifiers.dsa_with_sha384, HashAlgorithm.sha384, SignatureAlgorithm.dsa)
    addCertSigAlgOID(h, NISTObjectIdentifiers.dsa_with_sha512, HashAlgorithm.sha512, SignatureAlgorithm.dsa)
    addCertSigAlgOID(h, OIWObjectIdentifiers.dsaWithSHA1, HashAlgorithm.sha1, SignatureAlgorithm.dsa)
    addCertSigAlgOID(h, OIWObjectIdentifiers.sha1WithRSA, HashAlgorithm.sha1, SignatureAlgorithm.rsa)
    addCertSigAlgOID(h, PKCSObjectIdentifiers.sha1WithRSAEncryption, HashAlgorithm.sha1, SignatureAlgorithm.rsa)
    addCertSigAlgOID(h, PKCSObjectIdentifiers.sha224WithRSAEncryption, HashAlgorithm.sha224, SignatureAlgorithm.rsa)
    addCertSigAlgOID(h, PKCSObjectIdentifiers.sha256WithRSAEncryption, HashAlgorithm.sha256, SignatureAlgorithm.rsa)
    addCertSigAlgOID(h, PKCSObjectIdentifiers.sha384WithRSAEncryption, HashAlgorithm.sha384, SignatureAlgorithm.rsa)
    addCertSigAlgOID(h, PKCSObjectIdentifiers.sha512WithRSAEncryption, HashAlgorithm.sha512, SignatureAlgorithm.rsa)
    addCertSigAlgOID(h, X9ObjectIdentifiers.ecdsa_with_SHA1, HashAlgorithm.sha1, SignatureAlgorithm.ecdsa)
    addCertSigAlgOID(h, X9ObjectIdentifiers.ecdsa_with_SHA224, HashAlgorithm.sha224, SignatureAlgorithm.ecdsa)
    addCertSigAlgOID(h, X9ObjectIdentifiers.ecdsa_with_SHA256, HashAlgorithm.sha256, SignatureAlgorithm.ecdsa)
    addCertSigAlgOID(h, X9ObjectIdentifiers.ecdsa_with_SHA384, HashAlgorithm.sha384, SignatureAlgorithm.ecdsa)
    addCertSigAlgOID(h, X9ObjectIdentifiers.ecdsa_with_SHA512, HashAlgorithm.sha512, SignatureAlgorithm.ecdsa)
    addCertSigAlgOID(h, X9ObjectIdentifiers.id_dsa_with_sha1, HashAlgorithm.sha1, SignatureAlgorithm.dsa)
    addCertSigAlgOID(h, EACObjectIdentifiers.id_TA_ECDSA_SHA_1, HashAlgorithm.sha1, SignatureAlgorithm.ecdsa)
    addCertSigAlgOID(h, EACObjectIdentifiers.id_TA_ECDSA_SHA_224, HashAlgorithm.sha224, SignatureAlgorithm.ecdsa)
    addCertSigAlgOID(h, EACObjectIdentifiers.id_TA_ECDSA_SHA_256, HashAlgorithm.sha256, SignatureAlgorithm.ecdsa)
    addCertSigAlgOID(h, EACObjectIdentifiers.id_TA_ECDSA_SHA_384, HashAlgorithm.sha384, SignatureAlgorithm.ecdsa)
    addCertSigAlgOID(h, EACObjectIdentifiers.id_TA_ECDSA_SHA_512, HashAlgorithm.sha512, SignatureAlgorithm.ecdsa)
    addCertSigAlgOID(h, EACObjectIdentifiers.id_TA_RSA_v1_5_SHA_1, HashAlgorithm.sha1, SignatureAlgorithm.rsa)
    addCertSigAlgOID(h, EACObjectIdentifiers.id_TA_RSA_v1_5_SHA_256, HashAlgorithm.sha256, SignatureAlgorithm.rsa)
    addCertSigAlgOID(h, BSIObjectIdentifiers.ecdsa_plain_SHA1, HashAlgorithm.sha1, SignatureAlgorithm.ecdsa)
    addCertSigAlgOID(h, BSIObjectIdentifiers.ecdsa_plain_SHA224, HashAlgorithm.sha224, SignatureAlgorithm.ecdsa)
    addCertSigAlgOID(h, BSIObjectIdentifiers.ecdsa_plain_SHA256, HashAlgorithm.sha256, SignatureAlgorithm.ecdsa)
    addCertSigAlgOID(h, BSIObjectIdentifiers.ecdsa_plain_SHA384, HashAlgorithm.sha384, SignatureAlgorithm.ecdsa)
    addCertSigAlgOID(h, BSIObjectIdentifiers.ecdsa_plain_SHA512, HashAlgorithm.sha512, SignatureAlgorithm.ecdsa)
    addCertSigAlgOID(h, EdECObjectIdentifiers.id_Ed25519, SignatureAndHashAlgorithm.ed25519)
    addCertSigAlgOID(h, EdECObjectIdentifiers.id_Ed448, SignatureAndHashAlgorithm.ed448)
    addCertSigAlgOID(h, NISTObjectIdentifiers.id_ml_dsa_44, SignatureAndHashAlgorithm.mldsa44)
    addCertSigAlgOID(h, NISTObjectIdentifiers.id_ml_dsa_65, SignatureAndHashAlgorithm.mldsa65)
    addCertSigAlgOID(h, NISTObjectIdentifiers.id_ml_dsa_87, SignatureAndHashAlgorithm.mldsa87)
    addCertSigAlgOID(h, NISTObjectIdentifiers.id_slh_dsa_sha2_128s, SignatureAndHashAlgorithm.slhdsa_sha2_128s)
    addCertSigAlgOID(h, NISTObjectIdentifiers.id_slh_dsa_sha2_128f, SignatureAndHashAlgorithm.slhdsa_sha2_128f)
    addCertSigAlgOID(h, NISTObjectIdentifiers.id_slh_dsa_sha2_192s, SignatureAndHashAlgorithm.slhdsa_sha2_192s)
    addCertSigAlgOID(h, NISTObjectIdentifiers.id_slh_dsa_sha2_192f, SignatureAndHashAlgorithm.slhdsa_sha2_192f)
    addCertSigAlgOID(h, NISTObjectIdentifiers.id_slh_dsa_sha2_256s, SignatureAndHashAlgorithm.slhdsa_sha2_256s)
    addCertSigAlgOID(h, NISTObjectIdentifiers.id_slh_dsa_sha2_256f, SignatureAndHashAlgorithm.slhdsa_sha2_256f)
    addCertSigAlgOID(h, NISTObjectIdentifiers.id_slh_dsa_shake_128s, SignatureAndHashAlgorithm.slhdsa_shake_128s)
    addCertSigAlgOID(h, NISTObjectIdentifiers.id_slh_dsa_shake_128f, SignatureAndHashAlgorithm.slhdsa_shake_128f)
    addCertSigAlgOID(h, NISTObjectIdentifiers.id_slh_dsa_shake_192s, SignatureAndHashAlgorithm.slhdsa_shake_192s)
    addCertSigAlgOID(h, NISTObjectIdentifiers.id_slh_dsa_shake_192f, SignatureAndHashAlgorithm.slhdsa_shake_192f)
    addCertSigAlgOID(h, NISTObjectIdentifiers.id_slh_dsa_shake_256s, SignatureAndHashAlgorithm.slhdsa_shake_256s)
    addCertSigAlgOID(h, NISTObjectIdentifiers.id_slh_dsa_shake_256f, SignatureAndHashAlgorithm.slhdsa_shake_256f)
    addCertSigAlgOID(h, RosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_256,            SignatureAndHashAlgorithm.gostr34102012_256)
    addCertSigAlgOID(h, RosstandartObjectIdentifiers.id_tc26_signwithdigest_gost_3410_12_512,            SignatureAndHashAlgorithm.gostr34102012_512)
    addCertSigAlgOID(h, GMObjectIdentifiers.sm2sign_with_sm3, SignatureAndHashAlgorithm.sm2sig_sm3)
    return h
    }

    static public func createDefaultSupportedSigAlgs(): Vector {
    let result: Vector = Vector()
    result.addElement(SignatureAndHashAlgorithm.ed25519)
    result.addElement(SignatureAndHashAlgorithm.ed448)
    result.addElement(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha256, SignatureAlgorithm.ecdsa))
    result.addElement(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha384, SignatureAlgorithm.ecdsa))
    result.addElement(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha512, SignatureAlgorithm.ecdsa))
    result.addElement(SignatureAndHashAlgorithm.rsa_pss_pss_sha256)
    result.addElement(SignatureAndHashAlgorithm.rsa_pss_pss_sha384)
    result.addElement(SignatureAndHashAlgorithm.rsa_pss_pss_sha512)
    result.addElement(SignatureAndHashAlgorithm.rsa_pss_rsae_sha256)
    result.addElement(SignatureAndHashAlgorithm.rsa_pss_rsae_sha384)
    result.addElement(SignatureAndHashAlgorithm.rsa_pss_rsae_sha512)
    result.addElement(SignatureAndHashAlgorithm.mldsa44)
    result.addElement(SignatureAndHashAlgorithm.mldsa65)
    result.addElement(SignatureAndHashAlgorithm.mldsa87)
    result.addElement(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha256, SignatureAlgorithm.rsa))
    result.addElement(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha384, SignatureAlgorithm.rsa))
    result.addElement(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha512, SignatureAlgorithm.rsa))
    result.addElement(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha256, SignatureAlgorithm.dsa))
    result.addElement(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha384, SignatureAlgorithm.dsa))
    result.addElement(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha512, SignatureAlgorithm.dsa))
    result.addElement(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha224, SignatureAlgorithm.ecdsa))
    result.addElement(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha224, SignatureAlgorithm.rsa))
    result.addElement(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha224, SignatureAlgorithm.dsa))
    result.addElement(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha1, SignatureAlgorithm.ecdsa))
    result.addElement(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha1, SignatureAlgorithm.rsa))
    result.addElement(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha1, SignatureAlgorithm.dsa))
    return result
    }

    static public func checkUint8(i: Int16) {
    if (!isValidUint8(i))        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

    static public func checkUint16(i: Int64) {
    if (!isValidUint16(i))        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

    static public func checkUint24(i: Int64) {
    if (!isValidUint24(i))        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

    static public func checkUint32(i: Int64) {
    if (!isValidUint32(i))        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

    static public func checkUint48(i: Int64) {
    if (!isValidUint48(i))        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

    static public func checkUint64(i: Int64) {
    if (!isValidUint64(i))        {
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

    static public func isValidUint8(i: Int16): Bool {
    return (i & 0xFF) == i
    }

    static public func isValidUint16(i: Int64): Bool {
    return (i & 0xFFFF) == i
    }

    static public func isValidUint24(i: Int64): Bool {
    return (i & 0xFFFFFF) == i
    }

    static public func isValidUint32(i: Int64): Bool {
    return (i & 0xFFFFFFFFL) == i
    }

    static public func isValidUint48(i: Int64): Bool {
    return (i & 0xFFFFFFFFFFFFL) == i
    }

    static public func isValidUint64(i: Int64): Bool {
    return true
    }

    static public func isSSL(context: TlsContext): Bool {
    return context.getServerVersion().isSSL()
    }

    static public func isTLSv10(version: ProtocolVersion): Bool {
    return ProtocolVersion.TLSv10.isEqualOrEarlierVersionOf(version.getEquivalentTLSVersion())
    }

    static public func isTLSv11(version: ProtocolVersion): Bool {
    return ProtocolVersion.TLSv11.isEqualOrEarlierVersionOf(version.getEquivalentTLSVersion())
    }

    static public func isTLSv12(version: ProtocolVersion): Bool {
    return ProtocolVersion.TLSv12.isEqualOrEarlierVersionOf(version.getEquivalentTLSVersion())
    }

    static public func isTLSv13(version: ProtocolVersion): Bool {
    return ProtocolVersion.TLSv13.isEqualOrEarlierVersionOf(version.getEquivalentTLSVersion())
    }

    static public func writeUint8(i: Int16, output: OutputStream) {
    output.write(i)
    }

    static public func writeUint16(i: Int64, output: OutputStream) {
    output.write(i >>> 8)
    output.write(i)
    }

    static public func writeUint24(i: Int64, output: OutputStream) {
    output.write((byte)(i >>> 16))
    output.write((byte)(i >>> 8))
    output.write((byte)i)
    }

    static public func writeUint32(i: Int64, output: OutputStream) {
    output.write((byte)(i >>> 24))
    output.write((byte)(i >>> 16))
    output.write((byte)(i >>> 8))
    output.write((byte)i)
    }

    static public func writeUint48(i: Int64, output: OutputStream) {
    output.write((byte)(i >>> 40))
    output.write((byte)(i >>> 32))
    output.write((byte)(i >>> 24))
    output.write((byte)(i >>> 16))
    output.write((byte)(i >>> 8))
    output.write((byte)i)
    }

    static public func writeUint64(i: Int64, output: OutputStream) {
    output.write((byte)(i >>> 56))
    output.write((byte)(i >>> 48))
    output.write((byte)(i >>> 40))
    output.write((byte)(i >>> 32))
    output.write((byte)(i >>> 24))
    output.write((byte)(i >>> 16))
    output.write((byte)(i >>> 8))
    output.write((byte)i)
    }

    static public func writeOpaque8(buf: Array<Int8>, output: OutputStream) {
    checkUint8(buf.size)
    writeUint8(buf.size, output)
    output.write(buf)
    }

    static public func writeOpaque16(buf: Array<Int8>, output: OutputStream) {
    checkUint16(buf.size)
    writeUint16(buf.size, output)
    output.write(buf)
    }

    static public func writeOpaque24(buf: Array<Int8>, output: OutputStream) {
    checkUint24(buf.size)
    writeUint24(buf.size, output)
    output.write(buf)
    }

    static public func writeUint8Array(uints: Array<Int16>, output: OutputStream) {
    for (i in 0..uints.size) {
        writeUint8(uints[i], output)
    }
    }

    static public func writeUint8ArrayWithUint8Length(uints: Array<Int16>, output: OutputStream) {
    checkUint8(uints.size)
    writeUint8(uints.size, output)
    writeUint8Array(uints, output)
    }

    static public func writeUint16Array(uints: Array<Int64>, output: OutputStream) {
    for (i in 0..uints.size) {
        writeUint16(uints[i], output)
    }
    }

    static public func writeUint16ArrayWithUint8Length(uints: Array<Int64>, buf: Array<Int8>, offset: Int64) {
    let length: Int64 = 2 * uints.size
    checkUint8(length)
    writeUint8(length, buf, offset)
    writeUint16Array(uints, buf, offset + 1)
    }

    static public func writeUint16ArrayWithUint16Length(uints: Array<Int64>, output: OutputStream) {
    let length: Int64 = 2 * uints.size
    checkUint16(length)
    writeUint16(length, output)
    writeUint16Array(uints, output)
    }

    static public func decodeOpaque8(buf: Array<Int8>): Array<Int8> {
    return decodeOpaque8(buf, 0)
    }

    static public func decodeOpaque16(buf: Array<Int8>): Array<Int8> {
    return decodeOpaque16(buf, 0)
    }

    static public func decodeUint8(buf: Array<Int8>): Int16 {
    if (buf == null)        {
            throw new IllegalArgumentException("'buf' cannot be null") {
    }
    if (buf.size != 1)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    return readUint8(buf, 0)
    }

    static public func decodeUint8ArrayWithUint8Length(buf: Array<Int8>): Array<Int16> {
    if (buf == null)        {
            throw new IllegalArgumentException("'buf' cannot be null") {
    }
    if (buf.size < 1)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let count: Int64 = readUint8(buf, 0)
    if (buf.size != (count + 1))        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let uints: Array<Int16> = Array<Int16>(count)
    for (i in 0..count) {
        uints[i] = readUint8(buf, i + 1)
    }
    return uints
    }

    static public func decodeUint16(buf: Array<Int8>): Int64 {
    if (buf == null)        {
            throw new IllegalArgumentException("'buf' cannot be null") {
    }
    if (buf.size != 2)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    return readUint16(buf, 0)
    }

    static public func decodeUint16ArrayWithUint8Length(buf: Array<Int8>): Array<Int64> {
    if (buf == null)        {
            throw new IllegalArgumentException("'buf' cannot be null") {
    }
    let length: Int64 = readUint8(buf, 0)
    if (buf.size != (length + 1) || (length & 1) != 0)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let count: Int64 = length / 2, pos = 1
    let uints: Array<Int64> = Array<Int64>(count)
    for (i in 0..count) {
        uints[i] = readUint16(buf, pos)
        pos += 2
    }
    return uints
    }

    static public func decodeUint32(buf: Array<Int8>): Int64 {
    if (buf == null)        {
            throw new IllegalArgumentException("'buf' cannot be null") {
    }
    if (buf.size != 4)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    return readUint32(buf, 0)
    }

    static public func encodeOpaque8(buf: Array<Int8>): Array<Int8> {
    checkUint8(buf.size)
    return Arrays.prepend(buf, (byte)buf.size)
    }

    static public func encodeOpaque16(buf: Array<Int8>): Array<Int8> {
    checkUint16(buf.size)
    let r: Array<Int8> = Array<Int8>(2 + buf.size)
    writeUint16(buf.size, r, 0)
    Array::copyOf(buf,  buf.size)
    return r
    }

    static public func encodeOpaque24(buf: Array<Int8>): Array<Int8> {
    checkUint24(buf.size)
    let r: Array<Int8> = Array<Int8>(3 + buf.size)
    writeUint24(buf.size, r, 0)
    Array::copyOf(buf,  buf.size)
    return r
    }

    static public func encodeUint8(uint: Int16): Array<Int8> {
    checkUint8(uint)
    let encoding: Array<Int8> = Array<Int8>(1)
    writeUint8(uint, encoding, 0)
    return encoding
    }

    static public func encodeUint8ArrayWithUint8Length(uints: Array<Int16>): Array<Int8> {
    let result: Array<Int8> = Array<Int8>(1 + uints.size)
    writeUint8ArrayWithUint8Length(uints, result, 0)
    return result
    }

    static public func encodeUint16(uint: Int64): Array<Int8> {
    checkUint16(uint)
    let encoding: Array<Int8> = Array<Int8>(2)
    writeUint16(uint, encoding, 0)
    return encoding
    }

    static public func encodeUint16ArrayWithUint8Length(uints: Array<Int64>): Array<Int8> {
    let length: Int64 = 2 * uints.size
    let result: Array<Int8> = Array<Int8>(1 + length)
    writeUint16ArrayWithUint8Length(uints, result, 0)
    return result
    }

    static public func encodeUint16ArrayWithUint16Length(uints: Array<Int64>): Array<Int8> {
    let length: Int64 = 2 * uints.size
    let result: Array<Int8> = Array<Int8>(2 + length)
    writeUint16ArrayWithUint16Length(uints, result, 0)
    return result
    }

    static public func encodeUint24(uint: Int64): Array<Int8> {
    checkUint24(uint)
    let encoding: Array<Int8> = Array<Int8>(3)
    writeUint24(uint, encoding, 0)
    return encoding
    }

    static public func encodeUint32(uint: Int64): Array<Int8> {
    checkUint32(uint)
    let encoding: Array<Int8> = Array<Int8>(4)
    writeUint32(uint, encoding, 0)
    return encoding
    }

    static public func encodeVersion(version: ProtocolVersion): Array<Int8> {
    return new byte[]{
            (byte)version.getMajorVersion(),
            (byte)version.getMinorVersion()
        }
    }

    static public func readInt32(buf: Array<Int8>, offset: Int64): Int64 {
    let n: Int64 = buf[offset] << 24
    n |= (buf[++offset] & 0xff) << 16
    n |= (buf[++offset] & 0xff) << 8
    n |= (buf[++offset] & 0xff)
    return n
    }

    static public func readUint8(input: InputStream): Int16 {
    let i: Int64 = input.read()
    if (i < 0)        {
            throw new EOFException() {
    }
    return i.toInt16()
    }

    static public func readUint16(input: InputStream): Int64 {
    let i1: Int64 = input.read()
    let i2: Int64 = input.read()
    if (i2 < 0)        {
            throw new EOFException() {
    }
    return (i1 << 8) | i2
    }

    static public func readUint24(input: InputStream): Int64 {
    let i1: Int64 = input.read()
    let i2: Int64 = input.read()
    let i3: Int64 = input.read()
    if (i3 < 0)        {
            throw new EOFException() {
    }
    return (i1 << 16) | (i2 << 8) | i3
    }

    static public func readUint32(input: InputStream): Int64 {
    let i1: Int64 = input.read()
    let i2: Int64 = input.read()
    let i3: Int64 = input.read()
    let i4: Int64 = input.read()
    if (i4 < 0)        {
            throw new EOFException() {
    }
    return ((i1 << 24) | (i2 << 16) | (i3 << 8) | i4) & 0xFFFFFFFFL
    }

    static public func readUint48(input: InputStream): Int64 {
    let hi: Int64 = readUint24(input)
    let lo: Int64 = readUint24(input)
    return ((long)(hi & 0xffffffffL) << 24) | (long)(lo & 0xffffffffL)
    }

    static public func readAllOrNothing(length: Int64, input: InputStream): Array<Int8> {
    if (length < 1) {
        return EMPTY_BYTES
    }
    let buf: Array<Int8> = Array<Int8>(length)
    let read: Int64 = Streams.readFully(input, buf)
    if (read == 0) {
        return null
    }
    if (read != length)        {
            throw new EOFException() {
    }
    return buf
    }

    static public func readFully(length: Int64, input: InputStream): Array<Int8> {
    if (length < 1) {
        return EMPTY_BYTES
    }
    let buf: Array<Int8> = Array<Int8>(length)
    if (length != Streams.readFully(input, buf))        {
            throw new EOFException() {
    }
    return buf
    }

    static public func readOpaque8(input: InputStream): Array<Int8> {
    let length: Int16 = readUint8(input)
    return readFully(length, input)
    }

    static public func readOpaque16(input: InputStream): Array<Int8> {
    let length: Int64 = readUint16(input)
    return readFully(length, input)
    }

    static public func readOpaque24(input: InputStream): Array<Int8> {
    let length: Int64 = readUint24(input)
    return readFully(length, input)
    }

    static public func readUint8Array(count: Int64, input: InputStream): Array<Int16> {
    let uints: Array<Int16> = Array<Int16>(count)
    for (i in 0..count) {
        uints[i] = readUint8(input)
    }
    return uints
    }

    static public func readUint8ArrayWithUint8Length(input: InputStream, minLength: Int64): Array<Int16> {
    let length: Int64 = readUint8(input)
    if (length < minLength)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    return readUint8Array(length, input)
    }

    static public func readUint16Array(count: Int64, input: InputStream): Array<Int64> {
    let uints: Array<Int64> = Array<Int64>(count)
    for (i in 0..count) {
        uints[i] = readUint16(input)
    }
    return uints
    }

    static public func readVersion(buf: Array<Int8>, offset: Int64): ProtocolVersion {
    return ProtocolVersion[buf[offset] & 0xFF, buf[offset + 1] & 0xFF]
    }

    static public func readASN1Object(encoding: Array<Int8>): ASN1Primitive {
    let asn1: ASN1InputStream = ASN1InputStream(encoding)
    let result: ASN1Primitive = asn1.readObject()
    if (null == result)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    if (null != asn1.readObject())        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    return result
    }

    static public func readDERObject(encoding: Array<Int8>): ASN1Primitive {
    // * NOTE: The current ASN.1 parsing code can't enforce DER-only parsing, but since DER is
         * canonical, we can check it by re-encoding the result and comparing to the original.
    // ASN1Primitive result = readASN1Object(encoding);
    requireDEREncoding(result, encoding)
    return result
    }

    static public func requireDEREncoding(asn1: ASN1Object, encoding: Array<Int8>) {
    // * NOTE: The current ASN.1 parsing code can't enforce DER-only parsing, but since DER is
         * canonical, we can check it by re-encoding the result and comparing to the original.
    // byte[] check = asn1.getEncoded(ASN1Encoding.DER);
    if (!Arrays.areEqual(check, encoding))        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    }

    static public func writeGMTUnixTime(buf: Array<Int8>, offset: Int64) {
    let t: Int64 = (time() / 1000L).toInt64()
    buf[offset] = (byte)(t >>> 24)
    buf[offset + 1] = (byte)(t >>> 16)
    buf[offset + 2] = (byte)(t >>> 8)
    buf[offset + 3] = (byte)t
    }

    static public func writeVersion(version: ProtocolVersion, output: OutputStream) {
    output.write(version.getMajorVersion())
    output.write(version.getMinorVersion())
    }

    static public func addIfSupported(supportedAlgs: Vector, crypto: TlsCrypto, alg: SignatureAndHashAlgorithm) {
    if (crypto.hasSignatureAndHashAlgorithm(alg))        {
            supportedAlgs.addElement(alg) {
    }
    }

    static public func addToSet(s: Vector, i: Int64): Bool {
    let result: Bool = !s.contains(i)
    if (result)        {
            s.add(i) {
    }
    return result
    }

    static public func getDefaultDSSSignatureAlgorithms(): Vector {
    return getDefaultSignatureAlgorithms(SignatureAlgorithm.dsa)
    }

    static public func getDefaultECDSASignatureAlgorithms(): Vector {
    return getDefaultSignatureAlgorithms(SignatureAlgorithm.ecdsa)
    }

    static public func getDefaultRSASignatureAlgorithms(): Vector {
    return getDefaultSignatureAlgorithms(SignatureAlgorithm.rsa)
    }

    static public func getDefaultSignatureAlgorithm(signatureAlgorithm: Int16): SignatureAndHashAlgorithm {
    // * RFC 5246 7.4.1.4.1. If the client does not send the signature_algorithms extension,
         * the server MUST do the following:
         * 
         * - If the negotiated key exchange algorithm is one of (RSA, DHE_RSA, DH_RSA, RSA_PSK,
         * ECDH_RSA, ECDHE_RSA), behave as if client had sent the value {sha1,rsa}.
         * 
         * - If the negotiated key exchange algorithm is one of (DHE_DSS, DH_DSS), behave as if
         * the client had sent the value {sha1,dsa}.
         * 
         * - If the negotiated key exchange algorithm is one of (ECDH_ECDSA, ECDHE_ECDSA),
         * behave as if the client had sent value {sha1,ecdsa}.
    // switch (signatureAlgorithm)        {
        case SignatureAlgorithm.dsa:
        case SignatureAlgorithm.ecdsa:
        case SignatureAlgorithm.rsa:
            return SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha1, signatureAlgorithm);
        default:
            return null;
        }
    }

    static public func getDefaultSignatureAlgorithms(signatureAlgorithm: Int16): Vector {
    let sigAndHashAlg: SignatureAndHashAlgorithm = getDefaultSignatureAlgorithm(signatureAlgorithm)
    return (if(null == sigAndHashAlg) { Vector() } else { vectorOfOne(sigAndHashAlg) })
    }

    static public func getDefaultSupportedSignatureAlgorithms(context: TlsContext): Vector {
    return getSupportedSignatureAlgorithms(context, DEFAULT_SUPPORTED_SIG_ALGS)
    }

    static public func getSupportedSignatureAlgorithms(context: TlsContext, candidates: Vector): Vector {
    let crypto: TlsCrypto = context.getCrypto()
    let count: Int64 = candidates.size
    let result: Vector = Vector(count)
    for (i in 0..count) {
        addIfSupported(result, crypto, (SignatureAndHashAlgorithm)candidates.elementAt(i))
    }
    return result
    }

    static public func getSignatureAndHashAlgorithm(context: TlsContext, signerCredentials: TlsCredentialedSigner): SignatureAndHashAlgorithm {
    return getSignatureAndHashAlgorithm(context.getServerVersion(), signerCredentials)
    }

    static public func getExtensionData(extensions: Hashtable, extensionType: Int64): Array<Int8> {
    return (if(extensions == null) { null } else { (extensions[extensionType] as Array<Int8>) })
    }

    static public func hasExpectedEmptyExtensionData(extensions: Hashtable, extensionType: Int64, alertDescription: Int16): Bool {
    let extension_data: Array<Int8> = getExtensionData(extensions, extensionType)
    if (extension_data == null) {
        return false
    }
    if (extension_data.size != 0)        {
            throw new TlsFatalAlert(alertDescription) {
    }
    return true
    }

    static public func importSession(sessionID: Array<Int8>, sessionParameters: SessionParameters): TlsSession {
    return TlsSessionImpl(sessionID, sessionParameters)
    }

    static public func isNullOrContainsNull(array: Array<Any>): Bool {
    if (null == array) {
        return true
    }
    let count: Int64 = array.size
    for (i in 0..count) {
        if (null == array[i]) {
            return true
        }
    }
    return false
    }

    static public func isNullOrEmpty(array: Array<Int8>): Bool {
    return null == array || array.size < 1
    }

    static public func isSignatureAlgorithmsExtensionAllowed(version: ProtocolVersion): Bool {
    return null != version            && ProtocolVersion.TLSv12.isEqualOrEarlierVersionOf(version.getEquivalentTLSVersion())
    }

    static public func getLegacyClientCertType(signatureAlgorithm: Int16): Int16 {
    match (signatureAlgorithm) {
        case SignatureAlgorithm.rsa =>
        return ClientCertificateType.rsa_sign
        case SignatureAlgorithm.dsa =>
        return ClientCertificateType.dss_sign
        case SignatureAlgorithm.ecdsa =>
        return ClientCertificateType.ecdsa_sign
    }
    }

    static public func getLegacySignatureAlgorithmClient(clientCertificateType: Int16): Int16 {
    match (clientCertificateType) {
        case ClientCertificateType.dss_sign =>
        return SignatureAlgorithm.dsa
        case ClientCertificateType.ecdsa_sign =>
        return SignatureAlgorithm.ecdsa
        case ClientCertificateType.rsa_sign =>
        return SignatureAlgorithm.rsa
    }
    }

    static public func getLegacySignatureAlgorithmClientCert(clientCertificateType: Int16): Int16 {
    match (clientCertificateType) {
        case ClientCertificateType.dss_sign =>
        case ClientCertificateType.dss_fixed_dh =>
        return SignatureAlgorithm.dsa
        case ClientCertificateType.ecdsa_sign =>
        case ClientCertificateType.ecdsa_fixed_ecdh =>
        return SignatureAlgorithm.ecdsa
        case ClientCertificateType.rsa_sign =>
        case ClientCertificateType.rsa_fixed_dh =>
        case ClientCertificateType.rsa_fixed_ecdh =>
        return SignatureAlgorithm.rsa
    }
    }

    static public func getLegacySignatureAlgorithmServer(keyExchangeAlgorithm: Int64): Int16 {
    match (keyExchangeAlgorithm) {
        case KeyExchangeAlgorithm.DHE_DSS =>
        case KeyExchangeAlgorithm.SRP_DSS =>
        return SignatureAlgorithm.dsa
        case KeyExchangeAlgorithm.ECDHE_ECDSA =>
        return SignatureAlgorithm.ecdsa
        case KeyExchangeAlgorithm.DHE_RSA =>
        case KeyExchangeAlgorithm.ECDHE_RSA =>
        case KeyExchangeAlgorithm.SRP_RSA =>
        return SignatureAlgorithm.rsa
    }
    }

    static public func getLegacySignatureAlgorithmServerCert(keyExchangeAlgorithm: Int64): Int16 {
    match (keyExchangeAlgorithm) {
        case KeyExchangeAlgorithm.DH_DSS =>
        case KeyExchangeAlgorithm.DHE_DSS =>
        case KeyExchangeAlgorithm.SRP_DSS =>
        return SignatureAlgorithm.dsa
        case KeyExchangeAlgorithm.ECDH_ECDSA =>
        case KeyExchangeAlgorithm.ECDHE_ECDSA =>
        return SignatureAlgorithm.ecdsa
        case KeyExchangeAlgorithm.DH_RSA =>
        case KeyExchangeAlgorithm.DHE_RSA =>
        case KeyExchangeAlgorithm.ECDH_RSA =>
        case KeyExchangeAlgorithm.ECDHE_RSA =>
        case KeyExchangeAlgorithm.RSA =>
        case KeyExchangeAlgorithm.RSA_PSK =>
        case KeyExchangeAlgorithm.SRP_RSA =>
        return SignatureAlgorithm.rsa
    }
    }

    static public func getLegacySupportedSignatureAlgorithms(): Vector {
    let result: Vector = Vector(3)
    result.append(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha1, SignatureAlgorithm.dsa))
    result.append(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha1, SignatureAlgorithm.ecdsa))
    result.append(SignatureAndHashAlgorithm.getInstance(HashAlgorithm.sha1, SignatureAlgorithm.rsa))
    return result
    }

    static public func encodeSupportedSignatureAlgorithms(supportedSignatureAlgorithms: Vector, output: OutputStream) {
    if (supportedSignatureAlgorithms == null || supportedSignatureAlgorithms.size < 1            || supportedSignatureAlgorithms.size >= (1 << 15))        {
            throw new IllegalArgumentException(
                "'supportedSignatureAlgorithms' must have length from 1 to (2^15 - 1)") {
    }
    // supported_signature_algorithms
    lgorithms        int length = 2 * supportedSignatureAlgorithms.size
    checkUint16(length)
    writeUint16(length, output)
    for (i in 0..supportedSignatureAlgorithms.size) {
        let entry: SignatureAndHashAlgorithm = (supportedSignatureAlgorithms.elementAt(i) as SignatureAndHashAlgorithm)
        if (entry.getSignature() == SignatureAlgorithm.anonymous)            {
                /*
                 * RFC 5246 7.4.1.4.1 The "anonymous" value is meaningless in this context but used
                 * in Section 7.4.3. It MUST NOT appear in this extension.
                 */
                throw new IllegalArgumentException(
                    "SignatureAlgorithm.anonymous MUST NOT appear in the signature_algorithms extension") {
        }
        entry.encode(output)
    }
    }

    static public func parseSupportedSignatureAlgorithms(input: InputStream): Vector {
    // supported_signature_algorithms
    gorithms        int length = readUint16(input)
    if (length < 2 || (length & 1) != 0)        {
            throw new TlsFatalAlert(AlertDescription.decode_error) {
    }
    let count: Int64 = length / 2
    let supportedSignatureAlgorithms: Vector = Vector(count)
    for (i in 0..count) {
        let sigAndHashAlg: SignatureAndHashAlgorithm = SignatureAndHashAlgorithm.parse(input)
        if (SignatureAlgorithm.anonymous != sigAndHashAlg.getSignature())            {
                supportedSignatureAlgorithms.addElement(sigAndHashAlg) {
        }
    }
    return supportedSignatureAlgorithms
    }

    static public func verifySupportedSignatureAlgorithm(supportedSignatureAlgorithms: Vector, signatureAlgorithm: SignatureAndHashAlgorithm) {
    verifySupportedSignatureAlgorithm(supportedSignatureAlgorithms, signatureAlgorithm,            AlertDescription.illegal_parameter)
    }

    static public func containsSignatureAlgorithm(supportedSignatureAlgorithms: Vector, signatureAlgorithm: SignatureAndHashAlgorithm): Bool {
    for (i in 0..supportedSignatureAlgorithms.size) {
        let entry: SignatureAndHashAlgorithm = (supportedSignatureAlgorithms.elementAt(i) as SignatureAndHashAlgorithm)
        if (entry == signatureAlgorithm) {
            return true
        }
    }
    return false
    }

    static public func containsAnySignatureAlgorithm(supportedSignatureAlgorithms: Vector, signatureAlgorithm: Int16): Bool {
    for (i in 0..supportedSignatureAlgorithms.size) {
        let entry: SignatureAndHashAlgorithm = (supportedSignatureAlgorithms.elementAt(i) as SignatureAndHashAlgorithm)
        if (entry.getSignature() == signatureAlgorithm) {
            return true
        }
    }
    return false
    }

    static public func PRF(securityParameters: SecurityParameters, secret: TlsSecret, asciiLabel: String, seed: Array<Int8>, length: Int64): TlsSecret {
    return secret.deriveUsingPRF(securityParameters.getPRFAlgorithm(), asciiLabel, seed, length)
    }

    static public func clone(data: Array<Int8>): Array<Int8> {
    return (if(null == data) { (null as Array<Int8>) } else { (if(data.size == 0) { EMPTY_BYTES } else { (data.clone() as Array<Int8>) }) })
    }

    static public func constantTimeAreEqual(len: Int64, a: Array<Int8>, aOff: Int64, b: Array<Int8>, bOff: Int64): Bool {
    let d: Int64 = 0
    for (i in 0..len) {
        d |= (a[aOff + i] ^ b[bOff + i])
    }
    return 0 == d
    }

    static public func copyOfRangeExact(original: Array<Int8>, from: Int64, to: Int64): Array<Int8> {
    let newLength: Int64 = to - from
    let copy: Array<Int8> = Array<Int8>(newLength)
    Array::copyOf(original,  newLength)
    return copy
    }

    static public func calculateExporterSeed(securityParameters: SecurityParameters, context: Array<Int8>): Array<Int8> {
    let cr: Array<Int8> = securityParameters.getClientRandom(), sr = securityParameters.getServerRandom()
    if (null == context)        {
            return Arrays.concatenate(cr, sr) {
    }
    if (!isValidUint16(context.size))        {
            throw new IllegalArgumentException("'context' must have length less than 2^16 (or be null)") {
    }
    let contextLength: Array<Int8> = Array<Int8>(2)
    writeUint16(context.size, contextLength, 0)
    return Arrays.concatenate(cr, sr, contextLength, context)
    }

    static public func calculateFinishedHMAC(securityParameters: SecurityParameters, baseKey: TlsSecret, transcriptHash: Array<Int8>): Array<Int8> {
    let prfCryptoHashAlgorithm: Int64 = securityParameters.getPRFCryptoHashAlgorithm()
    let prfHashLength: Int64 = securityParameters.getPRFHashLength()
    return calculateFinishedHMAC(prfCryptoHashAlgorithm, prfHashLength, baseKey, transcriptHash)
    }

    static public func establish13TrafficSecrets(context: TlsContext, transcriptHash: Array<Int8>, phaseSecret: TlsSecret, clientLabel: String, serverLabel: String, recordStream: RecordStream) {
    let securityParameters: SecurityParameters = context.getSecurityParametersHandshake()
    securityParameters.trafficSecretClient = deriveSecret(securityParameters, phaseSecret, clientLabel,            transcriptHash)
    if (null != serverLabel)        {
            securityParameters.trafficSecretServer = deriveSecret(securityParameters, phaseSecret, serverLabel,
                transcriptHash) {
    }
    // TODO[tls13] Early data (client->server only)
    ver only)        recordStream.setPendingCipher(initCipher(context))
    }

    static public func update13TrafficSecret(context: TlsContext, forServer: Bool) {
    let securityParameters: SecurityParameters = context.getSecurityParametersConnection()
    var current: TlsSecret
    if (forServer)        {
            current = securityParameters.getTrafficSecretServer();
            securityParameters.trafficSecretServer = update13TrafficSecret(securityParameters, current) {
    }
    else        {
            current = securityParameters.getTrafficSecretClient();
            securityParameters.trafficSecretClient = update13TrafficSecret(securityParameters, current);
        }
    if (null != current)        {
            current.destroy() {
    }
    }

    static public func getOIDForHashAlgorithm(hashAlgorithm: Int16): ASN1ObjectIdentifier {
    match (hashAlgorithm)        {
        case HashAlgorithm.md5:
            return PKCSObjectIdentifiers.md5;
        case HashAlgorithm.sha1:
            return X509ObjectIdentifiers.id_SHA1;
        case HashAlgorithm.sha224:
            return NISTObjectIdentifiers.id_sha224;
        case HashAlgorithm.sha256:
            return NISTObjectIdentifiers.id_sha256;
        case HashAlgorithm.sha384:
            return NISTObjectIdentifiers.id_sha384;
        case HashAlgorithm.sha512:
            return NISTObjectIdentifiers.id_sha512;
        default:
            throw new IllegalArgumentException("invalid HashAlgorithm: " + HashAlgorithm.getText(hashAlgorithm)) {
    }
    }

    static public func generate13CertificateVerify(crypto: TlsCrypto, credentialedSigner: TlsCredentialedSigner, contextString: String, handshakeHash: TlsHandshakeHash, signatureAndHashAlgorithm: SignatureAndHashAlgorithm): Array<Int8> {
    let streamSigner: TlsStreamSigner = credentialedSigner.getStreamSigner()
    let header: Array<Int8> = getCertificateVerifyHeader(contextString)
    let prfHash: Array<Int8> = getCurrentPRFHash(handshakeHash)
    if (null != streamSigner)        {
            OutputStream output = streamSigner.getOutputStream();
            output.write(header, 0, header.size);
            output.write(prfHash, 0, prfHash.size);
            return streamSigner.getSignature() {
    }
    let tlsHash: TlsHash = createHash(crypto, signatureAndHashAlgorithm)
    tlsHash.update(header, 0, header.size)
    tlsHash.update(prfHash, 0, prfHash.size)
    let hash: Array<Int8> = tlsHash.calculateHash()
    return credentialedSigner.generateRawSignature(hash)
    }

    static public func verify13CertificateVerify(supportedAlgorithms: Vector, contextString: String, handshakeHash: TlsHandshakeHash, certificate: TlsCertificate, certificateVerify: CertificateVerify) {
    // Verify the CertificateVerify message contains a correct signature.
    gnature.        boolean verified
    try        {
            int signatureScheme = certificateVerify.getAlgorithm();

            SignatureAndHashAlgorithm algorithm = SignatureScheme.getSignatureAndHashAlgorithm(signatureScheme);
            verifySupportedSignatureAlgorithm(supportedAlgorithms, algorithm, AlertDescription.illegal_parameter);

            Tls13Verifier verifier = certificate.createVerifier(signatureScheme);

            byte[] header = getCertificateVerifyHeader(contextString);
            byte[] prfHash = getCurrentPRFHash(handshakeHash);

            OutputStream output = verifier.getOutputStream();
            output.write(header, 0, header.size);
            output.write(prfHash, 0, prfHash.size);
            verified = verifier.verifySignature(certificateVerify.getSignature());
        }
    catch (TlsFatalAlert e)        {
            throw e;
        }
    catch (Exception e)        {
            throw new TlsFatalAlert(AlertDescription.decrypt_error, e);
        }
    if (!verified)        {
            throw new TlsFatalAlert(AlertDescription.decrypt_error) {
    }
    }

    static public func getCertificateVerifyHeader(contextString: String): Array<Int8> {
    let count: Int64 = contextString.size
    let header: Array<Int8> = Array<Int8>(64 + count + 1)
    for (i in 0..64) {
        header[i] = 0x20
    }
    for (i in 0..count) {
        let c: Rune = contextString[i]
        header[64 + i] = (byte)c
    }
    header[64 + count] = 0x00
    return header
    }

    static public func hasSigningCapability(clientCertificateType: Int16): Bool {
    match (clientCertificateType) {
        case ClientCertificateType.dss_sign =>
        case ClientCertificateType.ecdsa_sign =>
        case ClientCertificateType.rsa_sign =>
        return true
    }
    }

    static public func vectorOfOne(obj: Any): Vector {
    let v: Vector = Vector(1)
    v.addElement(obj)
    return v
    }

    static public func getCipherType(cipherSuite: Int64): Int64 {
    let encryptionAlgorithm: Int64 = getEncryptionAlgorithm(cipherSuite)
    return getEncryptionAlgorithmType(encryptionAlgorithm)
    }

    static public func getEncryptionAlgorithm(cipherSuite: Int64): Int64 {
    match (cipherSuite) {
        case CipherSuite.TLS_GOSTR341112_256_WITH_28147_CNT_IMIT =>
        return EncryptionAlgorithm._28147_CNT_IMIT
        case CipherSuite.TLS_DH_anon_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_PSK_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_RSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA =>
        return EncryptionAlgorithm._3DES_EDE_CBC
        case CipherSuite.TLS_DH_anon_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_DH_anon_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_anon_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_PSK_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_RSA_PSK_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_WITH_AES_128_CBC_SHA =>
        return EncryptionAlgorithm.AES_128_CBC
        case CipherSuite.TLS_AES_128_CCM_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CCM =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_AES_128_CCM =>
        case CipherSuite.TLS_RSA_WITH_AES_128_CCM =>
        return EncryptionAlgorithm.AES_128_CCM
        case CipherSuite.TLS_AES_128_CCM_8_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM_8 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256 =>
        case CipherSuite.TLS_PSK_DHE_WITH_AES_128_CCM_8 =>
        case CipherSuite.TLS_PSK_WITH_AES_128_CCM_8 =>
        case CipherSuite.TLS_RSA_WITH_AES_128_CCM_8 =>
        return EncryptionAlgorithm.AES_128_CCM_8
        case CipherSuite.TLS_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256 =>
        return EncryptionAlgorithm.AES_128_GCM
        case CipherSuite.TLS_DH_anon_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_DH_anon_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_anon_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_PSK_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_RSA_PSK_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_WITH_AES_256_CBC_SHA =>
        return EncryptionAlgorithm.AES_256_CBC
        case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CCM =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM =>
        case CipherSuite.TLS_PSK_WITH_AES_256_CCM =>
        case CipherSuite.TLS_RSA_WITH_AES_256_CCM =>
        return EncryptionAlgorithm.AES_256_CCM
        case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM_8 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8 =>
        case CipherSuite.TLS_PSK_DHE_WITH_AES_256_CCM_8 =>
        case CipherSuite.TLS_PSK_WITH_AES_256_CCM_8 =>
        case CipherSuite.TLS_RSA_WITH_AES_256_CCM_8 =>
        return EncryptionAlgorithm.AES_256_CCM_8
        case CipherSuite.TLS_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_anon_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384 =>
        return EncryptionAlgorithm.AES_256_GCM
        case CipherSuite.TLS_DH_anon_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256 =>
        return EncryptionAlgorithm.ARIA_128_CBC
        case CipherSuite.TLS_DH_anon_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256 =>
        return EncryptionAlgorithm.ARIA_128_GCM
        case CipherSuite.TLS_DH_anon_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_RSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384 =>
        return EncryptionAlgorithm.ARIA_256_CBC
        case CipherSuite.TLS_DH_anon_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384 =>
        return EncryptionAlgorithm.ARIA_256_GCM
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA =>
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_CBC_SHA =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256 =>
        return EncryptionAlgorithm.CAMELLIA_128_CBC
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        return EncryptionAlgorithm.CAMELLIA_128_GCM
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA =>
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_CBC_SHA =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384 =>
        return EncryptionAlgorithm.CAMELLIA_256_CBC
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        return EncryptionAlgorithm.CAMELLIA_256_GCM
        case CipherSuite.TLS_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256 =>
        return EncryptionAlgorithm.CHACHA20_POLY1305
        case CipherSuite.TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC =>
        return EncryptionAlgorithm.KUZNYECHIK_CTR_OMAC
        case CipherSuite.TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC =>
        return EncryptionAlgorithm.MAGMA_CTR_OMAC
        case CipherSuite.TLS_DHE_PSK_WITH_NULL_SHA =>
        case CipherSuite.TLS_ECDH_anon_WITH_NULL_SHA =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_NULL_SHA =>
        case CipherSuite.TLS_ECDH_RSA_WITH_NULL_SHA =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_NULL_SHA =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_NULL_SHA =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_NULL_SHA =>
        case CipherSuite.TLS_PSK_WITH_NULL_SHA =>
        case CipherSuite.TLS_RSA_PSK_WITH_NULL_SHA =>
        case CipherSuite.TLS_RSA_WITH_NULL_SHA =>
        return EncryptionAlgorithm.NULL
        case CipherSuite.TLS_DHE_PSK_WITH_NULL_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_NULL_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_NULL_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_NULL_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_NULL_SHA256 =>
        return EncryptionAlgorithm.NULL
        case CipherSuite.TLS_DHE_PSK_WITH_NULL_SHA384 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_NULL_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_NULL_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_NULL_SHA384 =>
        return EncryptionAlgorithm.NULL
        case CipherSuite.TLS_SHA256_SHA256 =>
        return EncryptionAlgorithm.NULL_HMAC_SHA256
        case CipherSuite.TLS_SHA384_SHA384 =>
        return EncryptionAlgorithm.NULL_HMAC_SHA384
        case CipherSuite.TLS_DH_anon_WITH_SEED_CBC_SHA =>
        case CipherSuite.TLS_DH_DSS_WITH_SEED_CBC_SHA =>
        case CipherSuite.TLS_DH_RSA_WITH_SEED_CBC_SHA =>
        case CipherSuite.TLS_DHE_DSS_WITH_SEED_CBC_SHA =>
        case CipherSuite.TLS_DHE_RSA_WITH_SEED_CBC_SHA =>
        case CipherSuite.TLS_RSA_WITH_SEED_CBC_SHA =>
        return EncryptionAlgorithm.SEED_CBC
        case CipherSuite.TLS_SM4_CCM_SM3 =>
        return EncryptionAlgorithm.SM4_CCM
        case CipherSuite.TLS_SM4_GCM_SM3 =>
        return EncryptionAlgorithm.SM4_GCM
    }
    }

    static public func getEncryptionAlgorithmType(encryptionAlgorithm: Int64): Int64 {
    match (encryptionAlgorithm) {
        case EncryptionAlgorithm.AES_128_CCM =>
        case EncryptionAlgorithm.AES_128_CCM_8 =>
        case EncryptionAlgorithm.AES_128_GCM =>
        case EncryptionAlgorithm.AES_256_CCM =>
        case EncryptionAlgorithm.AES_256_CCM_8 =>
        case EncryptionAlgorithm.AES_256_GCM =>
        case EncryptionAlgorithm.ARIA_128_GCM =>
        case EncryptionAlgorithm.ARIA_256_GCM =>
        case EncryptionAlgorithm.CAMELLIA_128_GCM =>
        case EncryptionAlgorithm.CAMELLIA_256_GCM =>
        case EncryptionAlgorithm.CHACHA20_POLY1305 =>
        case EncryptionAlgorithm.NULL_HMAC_SHA256 =>
        case EncryptionAlgorithm.NULL_HMAC_SHA384 =>
        case EncryptionAlgorithm.SM4_CCM =>
        case EncryptionAlgorithm.SM4_GCM =>
        return CipherType.aead
        case EncryptionAlgorithm.RC2_CBC_40 =>
        case EncryptionAlgorithm.IDEA_CBC =>
        case EncryptionAlgorithm.DES40_CBC =>
        case EncryptionAlgorithm.DES_CBC =>
        case EncryptionAlgorithm._3DES_EDE_CBC =>
        case EncryptionAlgorithm.AES_128_CBC =>
        case EncryptionAlgorithm.AES_256_CBC =>
        case EncryptionAlgorithm.ARIA_128_CBC =>
        case EncryptionAlgorithm.ARIA_256_CBC =>
        case EncryptionAlgorithm.CAMELLIA_128_CBC =>
        case EncryptionAlgorithm.CAMELLIA_256_CBC =>
        case EncryptionAlgorithm.SEED_CBC =>
        case EncryptionAlgorithm.SM4_CBC =>
        return CipherType.block
        case EncryptionAlgorithm._28147_CNT_IMIT =>
        case EncryptionAlgorithm.KUZNYECHIK_CTR_OMAC =>
        case EncryptionAlgorithm.MAGMA_CTR_OMAC =>
        case EncryptionAlgorithm.NULL =>
        case EncryptionAlgorithm.RC4_40 =>
        case EncryptionAlgorithm.RC4_128 =>
        return CipherType.stream
    }
    }

    static public func getKeyExchangeAlgorithm(cipherSuite: Int64): Int64 {
    match (cipherSuite) {
        case CipherSuite.TLS_DH_anon_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_DH_anon_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_DH_anon_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_DH_anon_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_anon_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DH_anon_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA =>
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA =>
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_anon_WITH_SEED_CBC_SHA =>
        return KeyExchangeAlgorithm.DH_anon
        case CipherSuite.TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_DSS_WITH_SEED_CBC_SHA =>
        return KeyExchangeAlgorithm.DH_DSS
        case CipherSuite.TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_RSA_WITH_SEED_CBC_SHA =>
        return KeyExchangeAlgorithm.DH_RSA
        case CipherSuite.TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_DSS_WITH_SEED_CBC_SHA =>
        return KeyExchangeAlgorithm.DHE_DSS
        case CipherSuite.TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CCM =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CCM =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_NULL_SHA =>
        case CipherSuite.TLS_DHE_PSK_WITH_NULL_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_NULL_SHA384 =>
        case CipherSuite.TLS_PSK_DHE_WITH_AES_128_CCM_8 =>
        case CipherSuite.TLS_PSK_DHE_WITH_AES_256_CCM_8 =>
        return KeyExchangeAlgorithm.DHE_PSK
        case CipherSuite.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM_8 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM_8 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_SEED_CBC_SHA =>
        return KeyExchangeAlgorithm.DHE_RSA
        case CipherSuite.TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_ECDH_anon_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_ECDH_anon_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_ECDH_anon_WITH_NULL_SHA =>
        return KeyExchangeAlgorithm.ECDH_anon
        case CipherSuite.TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_NULL_SHA =>
        return KeyExchangeAlgorithm.ECDH_ECDSA
        case CipherSuite.TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_NULL_SHA =>
        return KeyExchangeAlgorithm.ECDH_RSA
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_NULL_SHA =>
        return KeyExchangeAlgorithm.ECDHE_ECDSA
        case CipherSuite.TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_NULL_SHA =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_NULL_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_NULL_SHA384 =>
        return KeyExchangeAlgorithm.ECDHE_PSK
        case CipherSuite.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_NULL_SHA =>
        return KeyExchangeAlgorithm.ECDHE_RSA
        case CipherSuite.TLS_GOSTR341112_256_WITH_28147_CNT_IMIT =>
        case CipherSuite.TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC =>
        case CipherSuite.TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC =>
        return KeyExchangeAlgorithm.GOSTR341112_256
        case CipherSuite.TLS_AES_128_CCM_8_SHA256 =>
        case CipherSuite.TLS_AES_128_CCM_SHA256 =>
        case CipherSuite.TLS_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_SHA256_SHA256 =>
        case CipherSuite.TLS_SHA384_SHA384 =>
        case CipherSuite.TLS_SM4_CCM_SM3 =>
        case CipherSuite.TLS_SM4_GCM_SM3 =>
        return KeyExchangeAlgorithm.NULL
        case CipherSuite.TLS_PSK_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_PSK_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_PSK_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_AES_128_CCM =>
        case CipherSuite.TLS_PSK_WITH_AES_128_CCM_8 =>
        case CipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_PSK_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_AES_256_CCM =>
        case CipherSuite.TLS_PSK_WITH_AES_256_CCM_8 =>
        case CipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_NULL_SHA =>
        case CipherSuite.TLS_PSK_WITH_NULL_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_NULL_SHA384 =>
        return KeyExchangeAlgorithm.PSK
        case CipherSuite.TLS_RSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_AES_128_CCM =>
        case CipherSuite.TLS_RSA_WITH_AES_128_CCM_8 =>
        case CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_AES_256_CCM =>
        case CipherSuite.TLS_RSA_WITH_AES_256_CCM_8 =>
        case CipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_RSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_CBC_SHA =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_CBC_SHA =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_WITH_NULL_SHA =>
        case CipherSuite.TLS_RSA_WITH_NULL_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_SEED_CBC_SHA =>
        return KeyExchangeAlgorithm.RSA
        case CipherSuite.TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_RSA_PSK_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_RSA_PSK_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_RSA_PSK_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_NULL_SHA =>
        case CipherSuite.TLS_RSA_PSK_WITH_NULL_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_NULL_SHA384 =>
        return KeyExchangeAlgorithm.RSA_PSK
        case CipherSuite.TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_WITH_AES_256_CBC_SHA =>
        return KeyExchangeAlgorithm.SRP
        case CipherSuite.TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA =>
        return KeyExchangeAlgorithm.SRP_DSS
        case CipherSuite.TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA =>
        return KeyExchangeAlgorithm.SRP_RSA
    }
    }

    static public func getKeyExchangeAlgorithms(cipherSuites: Array<Int64>): Vector {
    let result: Vector = Vector()
    if (null != cipherSuites)        {
            for (int i = 0; i < cipherSuites.size; ++i)
            {
                addToSet(result, getKeyExchangeAlgorithm(cipherSuites[i]));
            }
            result.removeElement(-1) {
    }
    return result
    }

    static public func getMACAlgorithm(cipherSuite: Int64): Int64 {
    match (cipherSuite) {
        case CipherSuite.TLS_AES_128_CCM_SHA256 =>
        case CipherSuite.TLS_AES_128_CCM_8_SHA256 =>
        case CipherSuite.TLS_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_anon_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CCM =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CCM =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM_8 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM_8 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_PSK_DHE_WITH_AES_128_CCM_8 =>
        case CipherSuite.TLS_PSK_DHE_WITH_AES_256_CCM_8 =>
        case CipherSuite.TLS_PSK_WITH_AES_128_CCM =>
        case CipherSuite.TLS_PSK_WITH_AES_128_CCM_8 =>
        case CipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_AES_256_CCM =>
        case CipherSuite.TLS_PSK_WITH_AES_256_CCM_8 =>
        case CipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_AES_128_CCM =>
        case CipherSuite.TLS_RSA_WITH_AES_128_CCM_8 =>
        case CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_AES_256_CCM =>
        case CipherSuite.TLS_RSA_WITH_AES_256_CCM_8 =>
        case CipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_SHA256_SHA256 =>
        case CipherSuite.TLS_SHA384_SHA384 =>
        case CipherSuite.TLS_SM4_CCM_SM3 =>
        case CipherSuite.TLS_SM4_GCM_SM3 =>
        return MACAlgorithm._null
        case CipherSuite.TLS_DH_anon_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_DH_anon_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_DH_anon_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA =>
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA =>
        case CipherSuite.TLS_DH_anon_WITH_SEED_CBC_SHA =>
        case CipherSuite.TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA =>
        case CipherSuite.TLS_DH_DSS_WITH_SEED_CBC_SHA =>
        case CipherSuite.TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA =>
        case CipherSuite.TLS_DH_RSA_WITH_SEED_CBC_SHA =>
        case CipherSuite.TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA =>
        case CipherSuite.TLS_DHE_DSS_WITH_SEED_CBC_SHA =>
        case CipherSuite.TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_DHE_PSK_WITH_NULL_SHA =>
        case CipherSuite.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA =>
        case CipherSuite.TLS_DHE_RSA_WITH_SEED_CBC_SHA =>
        case CipherSuite.TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_ECDH_anon_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_ECDH_anon_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_ECDH_anon_WITH_NULL_SHA =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_NULL_SHA =>
        case CipherSuite.TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_ECDH_RSA_WITH_NULL_SHA =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_NULL_SHA =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_NULL_SHA =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_NULL_SHA =>
        case CipherSuite.TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_RSA_PSK_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_RSA_PSK_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_PSK_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_PSK_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_PSK_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_PSK_WITH_NULL_SHA =>
        case CipherSuite.TLS_RSA_PSK_WITH_NULL_SHA =>
        case CipherSuite.TLS_RSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_CBC_SHA =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_CBC_SHA =>
        case CipherSuite.TLS_RSA_WITH_NULL_SHA =>
        case CipherSuite.TLS_RSA_WITH_SEED_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_WITH_AES_128_CBC_SHA =>
        case CipherSuite.TLS_SRP_SHA_WITH_AES_256_CBC_SHA =>
        return MACAlgorithm.hmac_sha1
        case CipherSuite.TLS_DH_anon_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_NULL_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_NULL_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_NULL_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_NULL_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_NULL_SHA256 =>
        return MACAlgorithm.hmac_sha256
        case CipherSuite.TLS_DH_anon_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_NULL_SHA384 =>
        case CipherSuite.TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_NULL_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_NULL_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_NULL_SHA384 =>
        case CipherSuite.TLS_RSA_WITH_ARIA_256_CBC_SHA384 =>
        return MACAlgorithm.hmac_sha384
    }
    }

    static public func getMinimumVersion(cipherSuite: Int64): ProtocolVersion {
    match (cipherSuite) {
        case CipherSuite.TLS_AES_128_CCM_SHA256 =>
        case CipherSuite.TLS_AES_128_CCM_8_SHA256 =>
        case CipherSuite.TLS_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_SHA256_SHA256 =>
        case CipherSuite.TLS_SHA384_SHA384 =>
        case CipherSuite.TLS_SM4_CCM_SM3 =>
        case CipherSuite.TLS_SM4_GCM_SM3 =>
        return ProtocolVersion.TLSv13
        case CipherSuite.TLS_DH_anon_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_anon_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DH_anon_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_128_CCM =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_256_CCM =>
        case CipherSuite.TLS_DHE_PSK_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_128_CCM_8 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_256_CCM_8 =>
        case CipherSuite.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_GOSTR341112_256_WITH_28147_CNT_IMIT =>
        case CipherSuite.TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC =>
        case CipherSuite.TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC =>
        case CipherSuite.TLS_PSK_DHE_WITH_AES_128_CCM_8 =>
        case CipherSuite.TLS_PSK_DHE_WITH_AES_256_CCM_8 =>
        case CipherSuite.TLS_PSK_WITH_AES_128_CCM =>
        case CipherSuite.TLS_PSK_WITH_AES_128_CCM_8 =>
        case CipherSuite.TLS_PSK_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_AES_256_CCM =>
        case CipherSuite.TLS_PSK_WITH_AES_256_CCM_8 =>
        case CipherSuite.TLS_PSK_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_PSK_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_AES_128_CCM =>
        case CipherSuite.TLS_RSA_WITH_AES_128_CCM_8 =>
        case CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_AES_256_CCM =>
        case CipherSuite.TLS_RSA_WITH_AES_256_CCM_8 =>
        case CipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_WITH_ARIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_ARIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_ARIA_256_CBC_SHA384 =>
        case CipherSuite.TLS_RSA_WITH_ARIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256 =>
        case CipherSuite.TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384 =>
        case CipherSuite.TLS_RSA_WITH_NULL_SHA256 =>
        return ProtocolVersion.TLSv12
    }
    }

    static public func getNamedGroupRoles(cipherSuites: Array<Int64>): Vector {
    return cipherSuites |> getKeyExchangeAlgorithms |> getNamedGroupRoles
    }

    static public func isAEADCipherSuite(cipherSuite: Int64): Bool {
    return CipherType.aead == getCipherType(cipherSuite)
    }

    static public func isBlockCipherSuite(cipherSuite: Int64): Bool {
    return CipherType.block == getCipherType(cipherSuite)
    }

    static public func isStreamCipherSuite(cipherSuite: Int64): Bool {
    return CipherType.stream == getCipherType(cipherSuite)
    }

    static public func isValidCipherSuiteForSignatureAlgorithms(cipherSuite: Int64, sigAlgs: Vector): Bool {
    final int keyExchangeAlgorithm = getKeyExchangeAlgorithm(cipherSuite)
    match (keyExchangeAlgorithm) {
        case KeyExchangeAlgorithm.DHE_DSS =>
        case KeyExchangeAlgorithm.DHE_RSA =>
        case KeyExchangeAlgorithm.ECDHE_ECDSA =>
        case KeyExchangeAlgorithm.ECDHE_RSA =>
        case KeyExchangeAlgorithm.NULL =>
        case KeyExchangeAlgorithm.SRP_RSA =>
        case KeyExchangeAlgorithm.SRP_DSS =>
    }
    let count: Int64 = sigAlgs.size
    for (i in 0..count) {
        let sigAlg: Int16 = sigAlgs.elementAt(i).toInt16()
        if (null != sigAlg)            {
                short signatureAlgorithm = sigAlg.shortValue();

                if (isValidSignatureAlgorithmForServerKeyExchange(signatureAlgorithm, keyExchangeAlgorithm)) {
            return true;
                }
        }
    }
    return false
    }

    static public func isValidCipherSuiteForVersion(cipherSuite: Int64, version: ProtocolVersion): Bool {
    return isValidVersionForCipherSuite(cipherSuite, version)
    }

    static public func isValidSignatureSchemeForServerKeyExchange(signatureScheme: Int64, keyExchangeAlgorithm: Int64): Bool {
    let signatureAlgorithm: Int16 = SignatureScheme.getSignatureAlgorithm(signatureScheme)
    return isValidSignatureAlgorithmForServerKeyExchange(signatureAlgorithm, keyExchangeAlgorithm)
    }

    static public func isValidVersionForCipherSuite(cipherSuite: Int64, version: ProtocolVersion): Bool {
    version = version.getEquivalentTLSVersion()
    let minimumVersion: ProtocolVersion = getMinimumVersion(cipherSuite)
    if (minimumVersion == version) {
        return true
    }
    if (!minimumVersion.isEarlierVersionOf(version)) {
        return false
    }
    return ProtocolVersion.TLSv13.isEqualOrEarlierVersionOf(minimumVersion)            || ProtocolVersion.TLSv13.isLaterVersionOf(version)
    }

    static public func chooseSignatureAndHashAlgorithm(context: TlsContext, sigHashAlgs: Vector, signatureAlgorithm: Int16): SignatureAndHashAlgorithm {
    return chooseSignatureAndHashAlgorithm(context.getServerVersion(), sigHashAlgs, signatureAlgorithm)
    }

    static public func getUsableSignatureAlgorithms(sigHashAlgs: Vector): Vector {
    if (sigHashAlgs == null)        {
            Vector v = new Vector(3);
            v.addElement(SignatureAlgorithm.rsa);
            v.addElement(SignatureAlgorithm.dsa);
            v.addElement(SignatureAlgorithm.ecdsa) {
        ;
            return v
    }
    let v: Vector = Vector()
    for (i in 0..sigHashAlgs.size) {
        let sigHashAlg: SignatureAndHashAlgorithm = (sigHashAlgs.elementAt(i) as SignatureAndHashAlgorithm)
        if (sigHashAlg.getHash() >= MINIMUM_HASH_STRICT)            {
                Short sigAlg = sigHashAlg.getSignature();
                if (!v.contains(sigAlg))
                {
                    // TODO Check for crypto support before choosing (or pass in cached list?)
                    v.addElement(sigAlg) {
            ;
                }
        }
    }
    return v
    }

    static public func getCommonCipherSuite13(negotiatedVersion: ProtocolVersion, peerCipherSuites: Array<Int64>, localCipherSuites: Array<Int64>, useLocalOrder: Bool): Int64 {
    let ordered: Array<Int64> = peerCipherSuites, unordered = localCipherSuites
    if (useLocalOrder) {
        ordered = localCipherSuites;
            unordered = peerCipherSuites
    }
    for (i in 0..ordered.size) {
        let candidate: Int64 = ordered[i]
        if (Arrays.contains(unordered, candidate) &&                isValidVersionForCipherSuite(candidate, negotiatedVersion)) {
            return candidate
        }
    }
    return -1
    }

    static public func getCommonCipherSuites(peerCipherSuites: Array<Int64>, localCipherSuites: Array<Int64>, useLocalOrder: Bool): Array<Int64> {
    let ordered: Array<Int64> = peerCipherSuites, unordered = localCipherSuites
    if (useLocalOrder) {
        ordered = localCipherSuites;
            unordered = peerCipherSuites
    }
    let count: Int64 = 0, limit = min(ordered.size, unordered.size)
    let candidates: Array<Int64> = Array<Int64>(limit)
    for (i in 0..ordered.size) {
        let candidate: Int64 = ordered[i]
        if (!contains(candidates, 0, count, candidate)                && Arrays.contains(unordered, candidate)) {
            candidates[count++] = candidate
        }
    }
    if (count < limit)        {
            candidates = Arrays.copyOf(candidates, count) {
    }
    return candidates
    }

    static public func getSupportedCipherSuites(crypto: TlsCrypto, suites: Array<Int64>): Array<Int64> {
    return getSupportedCipherSuites(crypto, suites, 0, suites.size)
    }

    static public func isSupportedCipherSuite(crypto: TlsCrypto, cipherSuite: Int64): Bool {
    let keyExchangeAlgorithm: Int64 = getKeyExchangeAlgorithm(cipherSuite)
    if (!isSupportedKeyExchange(crypto, keyExchangeAlgorithm)) {
        return false
    }
    let encryptionAlgorithm: Int64 = getEncryptionAlgorithm(cipherSuite)
    if (encryptionAlgorithm < 0 || !crypto.hasEncryptionAlgorithm(encryptionAlgorithm)) {
        return false
    }
    let macAlgorithm: Int64 = getMACAlgorithm(cipherSuite)
    if (macAlgorithm != MACAlgorithm._null)        {
            if (macAlgorithm < 0 || !crypto.hasMacAlgorithm(macAlgorithm)) {
        return false
    }
    return true
    }

    static public func isSupportedKeyExchange(crypto: TlsCrypto, keyExchangeAlgorithm: Int64): Bool {
    match (keyExchangeAlgorithm)        {
        case KeyExchangeAlgorithm.DH_anon:
        case KeyExchangeAlgorithm.DH_DSS:
        case KeyExchangeAlgorithm.DH_RSA:
        case KeyExchangeAlgorithm.DHE_PSK:
            return crypto.hasDHAgreement();

        case KeyExchangeAlgorithm.DHE_DSS:
            return crypto.hasDHAgreement()
                && crypto.hasSignatureAlgorithm(SignatureAlgorithm.dsa);

        case KeyExchangeAlgorithm.DHE_RSA:
            return crypto.hasDHAgreement()
                && hasAnyRSASigAlgs(crypto);

        case KeyExchangeAlgorithm.ECDH_anon:
        case KeyExchangeAlgorithm.ECDH_ECDSA:
        case KeyExchangeAlgorithm.ECDH_RSA:
        case KeyExchangeAlgorithm.ECDHE_PSK:
            return crypto.hasECDHAgreement();

        case KeyExchangeAlgorithm.ECDHE_ECDSA:
            return crypto.hasECDHAgreement()
                && (crypto.hasSignatureAlgorithm(SignatureAlgorithm.ecdsa)
                    || crypto.hasSignatureAlgorithm(SignatureAlgorithm.ed25519)
                    || crypto.hasSignatureAlgorithm(SignatureAlgorithm.ed448));

        case KeyExchangeAlgorithm.ECDHE_RSA:
            return crypto.hasECDHAgreement()
                && hasAnyRSASigAlgs(crypto);

        case KeyExchangeAlgorithm.NULL:
        case KeyExchangeAlgorithm.PSK:
            return true;

        case KeyExchangeAlgorithm.RSA:
        case KeyExchangeAlgorithm.RSA_PSK:
            return crypto.hasRSAEncryption();

        case KeyExchangeAlgorithm.SRP:
            return crypto.hasSRPAuthentication();

        case KeyExchangeAlgorithm.SRP_DSS:
            return crypto.hasSRPAuthentication()
                && crypto.hasSignatureAlgorithm(SignatureAlgorithm.dsa);

        case KeyExchangeAlgorithm.SRP_RSA:
            return crypto.hasSRPAuthentication()
                && hasAnyRSASigAlgs(crypto) {
        case KeyExchangeAlgorithm.GOSTR341112_256 =>
    }
    }

    static public func isSupportedNamedGroup(crypto: TlsCrypto, namedGroup: Int64): Bool {
    if (!NamedGroup.refersToASpecificHybrid(namedGroup))        {
            return crypto.hasNamedGroup(namedGroup) {
    }
    return crypto.hasNamedGroup(NamedGroup.getHybridFirst(namedGroup))            && crypto.hasNamedGroup(NamedGroup.getHybridSecond(namedGroup))
    }

    static public func createHash(crypto: TlsCrypto, hashAlgorithm: Int16): TlsHash {
    return crypto.createHash(TlsCryptoUtils.getHash(hashAlgorithm))
    }

    static public func createKeyExchangeClient(client: TlsClient, keyExchange: Int64): TlsKeyExchange {
    let factory: TlsKeyExchangeFactory = client.getKeyExchangeFactory()
    match (keyExchange)        {
        case KeyExchangeAlgorithm.DH_anon:
            return factory.createDHanonKeyExchangeClient(keyExchange, client.getDHGroupVerifier());

        case KeyExchangeAlgorithm.DH_DSS:
        case KeyExchangeAlgorithm.DH_RSA:
            return factory.createDHKeyExchange(keyExchange);

        case KeyExchangeAlgorithm.DHE_DSS:
        case KeyExchangeAlgorithm.DHE_RSA:
            return factory.createDHEKeyExchangeClient(keyExchange, client.getDHGroupVerifier());

        case KeyExchangeAlgorithm.ECDH_anon:
            return factory.createECDHanonKeyExchangeClient(keyExchange);

        case KeyExchangeAlgorithm.ECDH_ECDSA:
        case KeyExchangeAlgorithm.ECDH_RSA:
            return factory.createECDHKeyExchange(keyExchange);

        case KeyExchangeAlgorithm.ECDHE_ECDSA:
        case KeyExchangeAlgorithm.ECDHE_RSA:
            return factory.createECDHEKeyExchangeClient(keyExchange);

        case KeyExchangeAlgorithm.RSA:
            return factory.createRSAKeyExchange(keyExchange);

        case KeyExchangeAlgorithm.DHE_PSK:
            return factory.createPSKKeyExchangeClient(keyExchange, client.getPSKIdentity(),
                client.getDHGroupVerifier());

        case KeyExchangeAlgorithm.ECDHE_PSK:
        case KeyExchangeAlgorithm.PSK:
        case KeyExchangeAlgorithm.RSA_PSK:
            return factory.createPSKKeyExchangeClient(keyExchange, client.getPSKIdentity(), null);

        case KeyExchangeAlgorithm.SRP:
        case KeyExchangeAlgorithm.SRP_DSS:
        case KeyExchangeAlgorithm.SRP_RSA:
            return factory.createSRPKeyExchangeClient(keyExchange, client.getSRPIdentity(),
                client.getSRPConfigVerifier());

        default:
            /*
             * Note: internal error here; the TlsProtocol implementation verifies that the
             * server-selected cipher suite was in the list of client-offered cipher suites, so if
             * we now can't produce an implementation, we shouldn't have offered it!
             */
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

    static public func createKeyExchangeServer(server: TlsServer, keyExchange: Int64): TlsKeyExchange {
    let factory: TlsKeyExchangeFactory = server.getKeyExchangeFactory()
    match (keyExchange)        {
        case KeyExchangeAlgorithm.DH_anon:
            return factory.createDHanonKeyExchangeServer(keyExchange, server.getDHConfig());

        case KeyExchangeAlgorithm.DH_DSS:
        case KeyExchangeAlgorithm.DH_RSA:
            return factory.createDHKeyExchange(keyExchange);

        case KeyExchangeAlgorithm.DHE_DSS:
        case KeyExchangeAlgorithm.DHE_RSA:
            return factory.createDHEKeyExchangeServer(keyExchange, server.getDHConfig());

        case KeyExchangeAlgorithm.ECDH_anon:
            return factory.createECDHanonKeyExchangeServer(keyExchange, server.getECDHConfig());

        case KeyExchangeAlgorithm.ECDH_ECDSA:
        case KeyExchangeAlgorithm.ECDH_RSA:
            return factory.createECDHKeyExchange(keyExchange);

        case KeyExchangeAlgorithm.ECDHE_ECDSA:
        case KeyExchangeAlgorithm.ECDHE_RSA:
            return factory.createECDHEKeyExchangeServer(keyExchange, server.getECDHConfig());

        case KeyExchangeAlgorithm.RSA:
            return factory.createRSAKeyExchange(keyExchange);

        case KeyExchangeAlgorithm.DHE_PSK:
            return factory.createPSKKeyExchangeServer(keyExchange, server.getPSKIdentityManager(), server.getDHConfig(),
                null);

        case KeyExchangeAlgorithm.ECDHE_PSK:
            return factory.createPSKKeyExchangeServer(keyExchange, server.getPSKIdentityManager(), null, server.getECDHConfig());

        case KeyExchangeAlgorithm.PSK:
        case KeyExchangeAlgorithm.RSA_PSK:
            return factory.createPSKKeyExchangeServer(keyExchange, server.getPSKIdentityManager(), null, null);

        case KeyExchangeAlgorithm.SRP:
        case KeyExchangeAlgorithm.SRP_DSS:
        case KeyExchangeAlgorithm.SRP_RSA:
            return factory.createSRPKeyExchangeServer(keyExchange, server.getSRPLoginParameters());

        default:
            /*
             * Note: internal error here; the TlsProtocol implementation verifies that the
             * server-selected cipher suite was in the list of client-offered cipher suites, so if
             * we now can't produce an implementation, we shouldn't have offered it!
             */
            throw new TlsFatalAlert(AlertDescription.internal_error) {
    }
    }

    static public func checkPeerSigAlgs(context: TlsContext, peerCertPath: Array<TlsCertificate>) {
    if (context.isServer())        {
            checkSigAlgOfClientCerts(context, peerCertPath) {
    }
    else        {
            checkSigAlgOfServerCerts(context, peerCertPath);
        }
    }

    static public func checkSigAlgOfClientCerts(context: TlsContext, clientCertPath: Array<TlsCertificate>) {
    let securityParameters: SecurityParameters = context.getSecurityParametersHandshake()
    let clientCertTypes: Array<Int16> = securityParameters.getClientCertTypes()
    let serverSigAlgsCert: Vector = securityParameters.getServerSigAlgsCert()
    let trustAnchorPos: Int64 = clientCertPath.size - 1
    for (i in 0..trustAnchorPos) {
        let subjectCert: TlsCertificate = clientCertPath[i]
        let issuerCert: TlsCertificate = clientCertPath[i + 1]
        let sigAndHashAlg: SignatureAndHashAlgorithm = getCertSigAndHashAlg(subjectCert, issuerCert)
        let valid: Bool = false
        if (null == sigAndHashAlg)            {
                // We don't recognize the 'signatureAlgorithm' of the certificate
            }
            else if (null == serverSigAlgsCert)
            {
                // TODO Review this (legacy) logic with RFC 4346 (7.4?.2?)
                if (null != clientCertTypes)
                {
                    for (int j = 0; j < clientCertTypes.size; ++j)
                    {
                        short signatureAlgorithm = getLegacySignatureAlgorithmClientCert(clientCertTypes[j]);
                        if (sigAndHashAlg.getSignature() == signatureAlgorithm)
                        {
                            valid = true;
                            break;
                        }
                    }
                }
            }
            else
            {
                /*
                 * RFC 5246 7.4.4 Any certificates provided by the client MUST be signed using a
                 * hash/signature algorithm pair found in supported_signature_algorithms.
                 */
                valid = containsSignatureAlgorithm(serverSigAlgsCert, sigAndHashAlg);
            }

            if (!valid)
            {
                throw new TlsFatalAlert(AlertDescription.bad_certificate) {
        }
    }
    }

    static public func checkSigAlgOfServerCerts(context: TlsContext, serverCertPath: Array<TlsCertificate>) {
    let securityParameters: SecurityParameters = context.getSecurityParametersHandshake()
    let clientSigAlgsCert: Vector = securityParameters.getClientSigAlgsCert()
    let clientSigAlgs: Vector = securityParameters.getClientSigAlgs()
    // * NOTE: For TLS 1.2, we'll check 'signature_algorithms' too (if it's distinct), since
         * there's no way of knowing whether the server understood 'signature_algorithms_cert'.
    // if (clientSigAlgs == clientSigAlgsCert || isTLSv13(securityParameters.getNegotiatedVersion()))        {
            clientSigAlgs = null;
        }
    let trustAnchorPos: Int64 = serverCertPath.size - 1
    for (i in 0..trustAnchorPos) {
        let subjectCert: TlsCertificate = serverCertPath[i]
        let issuerCert: TlsCertificate = serverCertPath[i + 1]
        let sigAndHashAlg: SignatureAndHashAlgorithm = getCertSigAndHashAlg(subjectCert, issuerCert)
        let valid: Bool = false
        if (null == sigAndHashAlg)            {
                // We don't recognize the 'signatureAlgorithm' of the certificate
            }
            else if (null == clientSigAlgsCert)
            {
                /*
                 * RFC 4346 7.4.2. Unless otherwise specified, the signing algorithm for the
                 * certificate MUST be the same as the algorithm for the certificate key.
                 */
                short signatureAlgorithm = getLegacySignatureAlgorithmServerCert(
                    securityParameters.getKeyExchangeAlgorithm());

                valid = (signatureAlgorithm == sigAndHashAlg.getSignature()); 
            }
            else
            {
                /*
                 * RFC 5246 7.4.2. If the client provided a "signature_algorithms" extension, then
                 * all certificates provided by the server MUST be signed by a hash/signature algorithm
                 * pair that appears in that extension.
                 */
                valid = containsSignatureAlgorithm(clientSigAlgsCert, sigAndHashAlg)
                    || (null != clientSigAlgs && containsSignatureAlgorithm(clientSigAlgs, sigAndHashAlg));
            }

            if (!valid)
            {
                throw new TlsFatalAlert(AlertDescription.bad_certificate) {
        }
    }
    }

    static public func checkClientCertificateType(certificateRequest: CertificateRequest, clientCertificateType: Int16, alertDescription: Int16) {
    if (clientCertificateType < 0            || !Arrays.contains(certificateRequest.getCertificateTypes(), clientCertificateType))        {
            throw new TlsFatalAlert(alertDescription) {
    }
    }

    static public func checkDowngradeMarker(randomBlock: Array<Int8>, downgradeMarker: Array<Int8>) {
    let len: Int64 = downgradeMarker.size
    if (constantTimeAreEqual(len, downgradeMarker, 0, randomBlock, randomBlock.size - len))        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter) {
    }
    }

    static public func areCertificatesEqual(a: Certificate, b: Certificate): Bool {
    let length: Int64 = a.getLength()
    if (b.getLength() == length)        {
            try
            {
                for (int i = 0; i < length; ++i)
                {
                    TlsCertificate ai = a.getCertificateAt(i);
                    TlsCertificate bi = b.getCertificateAt(i);

                    if (!Arrays.areEqual(ai.getEncoded(), bi.getEncoded()))
                    {
                        return false;
                    }
                }

                return true;
            }
            catch (IOException e) {
        }
    }
    return false
    }

    static public func isSafeRenegotiationServerCertificate(clientContext: TlsClientContext, serverCertificate: Certificate): Bool {
    let securityParametersConnection: SecurityParameters = clientContext.getSecurityParametersConnection()
    if (securityParametersConnection != null)        {
            Certificate previousCertificate = securityParametersConnection.getPeerCertificate();
            if (null != previousCertificate)
            {
                return areCertificatesEqual(previousCertificate, serverCertificate) {
        ;
            }
    }
    return false
    }

    static public func containsNonAscii(bs: Array<Int8>): Bool {
    for (i in 0..bs.size) {
        let c: Int64 = bs[i] & 0xFF
        if (c >= 0x80) {
            return true
        }
    }
    return false
    }

    static public func collectKeyShares(crypto: TlsCrypto, supportedGroups: Array<Int64>, keyShareGroups: Vector, clientAgreements: Hashtable, clientShares: Vector) {
    if (isNullOrEmpty(supportedGroups)) {
        return
    }
    if (null == keyShareGroups || keyShareGroups.size == 0) {
        return
    }
    for (i in 0..supportedGroups.size) {
        let supportedGroup: Int64 = supportedGroups[i]
        let supportedGroupElement: Int64 = supportedGroup
        if (!keyShareGroups.contains(supportedGroupElement) ||                clientAgreements.containsKey(supportedGroupElement)) {
            continue
        }
        let agreement: TlsAgreement = createKeyShare(crypto, supportedGroup, false)
        if (agreement != null)            {
                byte[] key_exchange = agreement.generateEphemeral();
                KeyShareEntry clientShare = new KeyShareEntry(supportedGroup, key_exchange);

                clientShares.addElement(clientShare);
                clientAgreements.put(supportedGroupElement, agreement) {
        }
    }
    }

    static public func createKeyShareSimple(crypto: TlsCrypto, keyShareGroup: Int64, isServer: Bool): TlsAgreement {
    if (crypto.hasNamedGroup(keyShareGroup))        {
            if (NamedGroup.refersToAnECDHCurve(keyShareGroup))
            {
                if (crypto.hasECDHAgreement())
                {
                    return crypto.createECDomain(new TlsECConfig(keyShareGroup)).createECDH();
                }
            }
            else if (NamedGroup.refersToASpecificFiniteField(keyShareGroup))
            {
                if (crypto.hasDHAgreement())
                {
                    return crypto.createDHDomain(new TlsDHConfig(keyShareGroup, true)).createDH();
                }
            }
            else if (NamedGroup.refersToASpecificKem(keyShareGroup))
            {
                if (crypto.hasKemAgreement())
                {
                    return crypto.createKemDomain(new TlsKemConfig(keyShareGroup, isServer)).createKem() {
        ;
                }
            }
    }
    return null
    }

    static public func supportsKeyShareGroup(crypto: TlsCrypto, keyShareGroup: Int64): Bool {
    if (!NamedGroup.refersToASpecificHybrid(keyShareGroup))        {
            return supportsKeyShareGroupSimple(crypto, keyShareGroup) {
    }
    return supportsKeyShareGroupSimple(crypto, NamedGroup.getHybridFirst(keyShareGroup))            && supportsKeyShareGroupSimple(crypto, NamedGroup.getHybridSecond(keyShareGroup))
    }

    static public func supportsKeyShareGroupSimple(crypto: TlsCrypto, keyShareGroup: Int64): Bool {
    if (crypto.hasNamedGroup(keyShareGroup))        {
            if (NamedGroup.refersToAnECDHCurve(keyShareGroup))
            {
                return crypto.hasECDHAgreement();
            }
            else if (NamedGroup.refersToASpecificFiniteField(keyShareGroup))
            {
                return crypto.hasDHAgreement();
            }
            else if (NamedGroup.refersToASpecificKem(keyShareGroup))
            {
                return crypto.hasKemAgreement() {
        ;
            }
    }
    return false
    }

    static public func generateEncryptedPreMasterSecret(context: TlsContext, encryptor: TlsEncryptor, output: OutputStream): TlsSecret {
    let version: ProtocolVersion = context.getRSAPreMasterSecretVersion()
    let preMasterSecret: TlsSecret = context.getCrypto().generateRSAPreMasterSecret(version)
    let encryptedPreMasterSecret: Array<Int8> = preMasterSecret.encrypt(encryptor)
    writeEncryptedPMS(context, encryptedPreMasterSecret, output)
    return preMasterSecret
    }

    static public func selectPreSharedKeyMode(clientSupportedModes: Array<Int16>, serverSupportedModes: Array<Int16>, useServerOrder: Bool): Int16 {
    if (!isNullOrEmpty(clientSupportedModes) && !isNullOrEmpty(serverSupportedModes))        {
            short[] ordered = useServerOrder ? serverSupportedModes : clientSupportedModes;
            short[] unordered = useServerOrder ? clientSupportedModes : serverSupportedModes;

            for (int i = 0; i < ordered.size; ++i)
            {
                short candidate = ordered[i];

                if (Arrays.contains(unordered, candidate) &&
                    PskKeyExchangeMode.isRecognized(candidate)) {
        return candidate;
                }
            }
    }
    return -1
    }

    static public func validateCertificateType13(certificateType: Int16, alertDescription: Int16): Int16 {
    if (CertificateType.OpenPGP == certificateType)        {
            throw new TlsFatalAlert(alertDescription, "The OpenPGP certificate type MUST NOT be used with TLS 1.3") {
    }
    return certificateType
    }

}