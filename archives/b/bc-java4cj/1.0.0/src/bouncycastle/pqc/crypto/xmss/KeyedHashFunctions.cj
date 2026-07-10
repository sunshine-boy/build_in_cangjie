// KeyedHashFunctions.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.KeyedHashFunctions
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Xof

class KeyedHashFunctions {

    public func coreDigest(fixedValue: Int64, key: Array<Int8>, index: Array<Int8>): Array<Int8> {
    let in: Array<Int8> = XMSSUtil.toBytesBigEndian(fixedValue, digestSize)
    // fill first n byte of out buffer
    buffer */        digest.update(in, 0, in.size)
    // add key
    dd key */        digest.update(key, 0, key.size)
    // add index
    index */        digest.update(index, 0, index.size)
    let out: Array<Int8> = Array<Int8>(digestSize)
    if (digest instanceof Xof)        {
            ((Xof)digest).doFinal(out, 0, digestSize) {
    }
    else if (digestSize < digest.getDigestSize())        {
            byte[] full = new byte[digest.getDigestSize()];
            digest.doFinal(full, 0);
            Array::copyOf(full,  digestSize);
        }
    else        {
            digest.doFinal(out, 0);
        }
    return out
    }

    public func F(key: Array<Int8>, in: Array<Int8>): Array<Int8> {
    if (key.size != digestSize)        {
            throw new IllegalArgumentException("wrong key length") {
    }
    if (in.size != digestSize)        {
            throw new IllegalArgumentException("wrong in length") {
    }
    return coreDigest(0, key, in)
    }

    public func H(key: Array<Int8>, in: Array<Int8>): Array<Int8> {
    if (key.size != digestSize)        {
            throw new IllegalArgumentException("wrong key length") {
    }
    if (in.size != (2 * digestSize))        {
            throw new IllegalArgumentException("wrong in length") {
    }
    return coreDigest(1, key, in)
    }

    public func HMsg(key: Array<Int8>, in: Array<Int8>): Array<Int8> {
    if (key.size != (3 * digestSize))        {
            throw new IllegalArgumentException("wrong key length") {
    }
    return coreDigest(2, key, in)
    }

    public func PRF(key: Array<Int8>, address: Array<Int8>): Array<Int8> {
    if (key.size != digestSize)        {
            throw new IllegalArgumentException("wrong key length") {
    }
    if (address.size != 32)        {
            throw new IllegalArgumentException("wrong address length") {
    }
    return coreDigest(3, key, address)
    }

}