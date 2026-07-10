// PGPPublicKeyRing.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPPublicKeyRing
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::ArmoredInputException
use bouncycastle::bcpg::BCPGInputStream
use bouncycastle::bcpg::Packet
use bouncycastle::bcpg::PacketTags
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::bcpg::TrustPacket
use bouncycastle::bcpg::UserDataPacket
use bouncycastle::openpgp::operator::KeyFingerPrintCalculator
use bouncycastle::util::Iterable
use bouncycastle::util::Longs
use std::collection
use std::io

class PGPPublicKeyRing {

    static public func checkKeys(keys: PGPPublicKey): PGPPublicKey {
    let rv: PGPPublicKey = ArrayList(keys.size)
    var i = 0
    while (i != keys.size) {
        let k: PGPPublicKey = (keys[i] as PGPPublicKey)
        if (i == 0)            {
                if (!k.isMasterKey())
                {
                    throw new IllegalArgumentException("key 0 must be a master key") {
            ;
                }
        }
        else            {
                if (k.isMasterKey())
                {
                    throw new IllegalArgumentException("key 0 can be only master key");
                }
            }
        rv.append(k)
        i++
    }
    return rv
    }

    public func ring(sub-keys: a master key and its
     * associated): key {
    this.keys = checkKeys(pubKeys)
    }

    public func getPublicKey(): PGPPublicKey {
    return (keys[0] as PGPPublicKey)
    }

    public func getKeysWithSignaturesBy(keyID: Int64): Iterator<PGPPublicKey> {
    let keysWithSigs: PGPPublicKey = ArrayList()
    var i = 0
    while (i != keys.size) {
        let k: PGPPublicKey = (keys[i] as PGPPublicKey)
        let sigIt: Iterator<PGPSignature> = k.getSignaturesForKeyID(keyID)
        if (sigIt.hasNext())            {
                keysWithSigs.add(k) {
        }
        i++
    }
    return keysWithSigs.iterator()
    }

    public func getPublicKeys(): Iterator<PGPPublicKey> {
    return Collections.unmodifiableList(keys).iterator()
    }

    public func iterator(): Iterator<PGPPublicKey> {
    return getPublicKeys()
    }

    public func getEncoded(): Array<Int8> {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    this.encode(bOut)
    return bOut.toByteArray()
    }

    public func encode(outStream: OutputStream) {
    encode(outStream, false)
    }

    static public func insertPublicKey(pubRing: PGPPublicKeyRing, pubKey: PGPPublicKey): PGPPublicKeyRing {
    let keys: PGPPublicKey = ArrayList(pubRing.keys)
    let found: Bool = false
    let masterFound: Bool = false
    var i = 0
    while (i != keys.size) {
        let key: PGPPublicKey = (keys[i] as PGPPublicKey)
        if (key.getKeyID() == pubKey.getKeyID())            {
                found = true;
                keys.set(i, pubKey) {
        }
        if (key.isMasterKey()) {
            masterFound = true
        }
        i++
    }
    if (!found)        {
            if (pubKey.isMasterKey())
            {
                if (masterFound)
                {
                    throw new IllegalArgumentException("cannot add a master key to a ring that already has one");
                }

                keys.append(0, pubKey);
            }
            else
            {
                keys.add(pubKey) {
        ;
            }
    }
    return PGPPublicKeyRing(keys)
    }

    static public func removePublicKey(pubRing: PGPPublicKeyRing, pubKey: PGPPublicKey): PGPPublicKeyRing {
    let count: Int64 = pubRing.keys.size
    let keyID: Int64 = pubKey.getKeyID()
    let result: PGPPublicKey = ArrayList(count)
    let found: Bool = false
    for (i in 0..count) {
        let key: PGPPublicKey = (pubRing.keys[i] as PGPPublicKey)
        if (key.getKeyID() == keyID) {
            found = true;
                continue
        }
        result.append(key)
    }
    if (!found) {
        return null
    }
    return PGPPublicKeyRing(result)
    }

    static public func join(first: PGPPublicKeyRing, second: PGPPublicKeyRing): PGPPublicKeyRing {
    return join(first, second, false, false)
    }

}