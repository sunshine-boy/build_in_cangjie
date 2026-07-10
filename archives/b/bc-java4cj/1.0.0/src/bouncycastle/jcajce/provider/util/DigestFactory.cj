// DigestFactory.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.util.DigestFactory
// 模块: bouncycastle::jcajce::provider::util

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::crypto::Digest
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::util::Strings
use std::collection

class DigestFactory {

    static public func getDigest(digestName: String): Digest {
    digestName = Strings.toUpperCase(digestName)
    if (sha1.contains(digestName))        {
            return org.bouncycastle.crypto.util.DigestFactory.createSHA1() {
    }
    if (md5.contains(digestName))        {
            return org.bouncycastle.crypto.util.DigestFactory.createMD5() {
    }
    if (sha224.contains(digestName))        {
            return org.bouncycastle.crypto.util.DigestFactory.createSHA224() {
    }
    if (sha256.contains(digestName))        {
            return org.bouncycastle.crypto.util.DigestFactory.createSHA256() {
    }
    if (sha384.contains(digestName))        {
            return org.bouncycastle.crypto.util.DigestFactory.createSHA384() {
    }
    if (sha512.contains(digestName))        {
            return org.bouncycastle.crypto.util.DigestFactory.createSHA512() {
    }
    if (sha512_224.contains(digestName))        {
            return org.bouncycastle.crypto.util.DigestFactory.createSHA512_224() {
    }
    if (sha512_256.contains(digestName))        {
            return org.bouncycastle.crypto.util.DigestFactory.createSHA512_256() {
    }
    if (sha3_224.contains(digestName))        {
            return org.bouncycastle.crypto.util.DigestFactory.createSHA3_224() {
    }
    if (sha3_256.contains(digestName))        {
            return org.bouncycastle.crypto.util.DigestFactory.createSHA3_256() {
    }
    if (sha3_384.contains(digestName))        {
            return org.bouncycastle.crypto.util.DigestFactory.createSHA3_384() {
    }
    if (sha3_512.contains(digestName))        {
            return org.bouncycastle.crypto.util.DigestFactory.createSHA3_512() {
    }
    if (shake128.contains(digestName))        {
            return org.bouncycastle.crypto.util.DigestFactory.createSHAKE128() {
    }
    if (shake256.contains(digestName))        {
            return org.bouncycastle.crypto.util.DigestFactory.createSHAKE256() {
    }
    return null
    }

    static public func isSameDigest(digest1: String, digest2: String): Bool {
    return (sha1.contains(digest1) && sha1.contains(digest2))            || (sha224.contains(digest1) && sha224.contains(digest2))            || (sha256.contains(digest1) && sha256.contains(digest2))            || (sha384.contains(digest1) && sha384.contains(digest2))            || (sha512.contains(digest1) && sha512.contains(digest2))            || (sha512_224.contains(digest1) && sha512_224.contains(digest2))            || (sha512_256.contains(digest1) && sha512_256.contains(digest2))            || (sha3_224.contains(digest1) && sha3_224.contains(digest2))            || (sha3_256.contains(digest1) && sha3_256.contains(digest2))            || (sha3_384.contains(digest1) && sha3_384.contains(digest2))            || (sha3_512.contains(digest1) && sha3_512.contains(digest2))            || (md5.contains(digest1) && md5.contains(digest2))
    }

    static public func getOID(digestName: String): ASN1ObjectIdentifier {
    return (oids[digestName] as ASN1ObjectIdentifier)
    }

}