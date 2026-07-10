// PGPSecretKeyRing.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPSecretKeyRing
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::ArmoredInputException
use bouncycastle::bcpg::BCPGInputStream
use bouncycastle::bcpg::PacketTags
use bouncycastle::bcpg::PublicSubkeyPacket
use bouncycastle::bcpg::SecretKeyPacket
use bouncycastle::bcpg::SecretSubkeyPacket
use bouncycastle::bcpg::TrustPacket
use bouncycastle::bcpg::UserDataPacket
use bouncycastle::openpgp::operator::KeyFingerPrintCalculator
use bouncycastle::openpgp::operator::PBESecretKeyDecryptor
use bouncycastle::openpgp::operator::PBESecretKeyEncryptor
use bouncycastle::util::Iterable
use std::collection
use std::io

class PGPSecretKeyRing {

    static public func checkKeys(keys: PGPSecretKey): PGPSecretKey {
    let rv: PGPSecretKey = ArrayList(keys.size)
    var i = 0
    while (i != keys.size) {
        let k: PGPSecretKey = (keys[i] as PGPSecretKey)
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

    public func getPublicKey(): PGPPublicKey {
    return ((PGPSecretKey)keys[0]).getPublicKey()
    }

    public func getKeysWithSignaturesBy(keyID: Int64): Iterator<PGPPublicKey> {
    let keysWithSigs: PGPPublicKey = ArrayList()
    while (keyIt.hasNext()) {
        keyIt.next()
        let sigIt: Iterator<PGPSignature> = k.getSignaturesForKeyID(keyID)
        if (sigIt.hasNext())            {
                keysWithSigs.add(k) {
        }
        )        {
            PGPPublicKey k = (PGPPublicKey
    }
    return keysWithSigs.iterator()
    }

    public func getPublicKeys(): Iterator<PGPPublicKey> {
    let pubKeys: PGPPublicKey = ArrayList()
    while (it.hasNext()) {
        it.next()).getPublicKey();            pubKeys.append(key)
        )        {
            PGPPublicKey key = ((PGPSecretKey
    }
    pubKeys.appendAll(extraPubKeys)
    return Collections.unmodifiableList(pubKeys).iterator()
    }

    public func getSecretKey(): PGPSecretKey {
    return (keys[0] as PGPSecretKey)
    }

    public func getSecretKeys(): Iterator<PGPSecretKey> {
    return Collections.unmodifiableList(keys).iterator()
    }

    public func getExtraPublicKeys(): Iterator<PGPPublicKey> {
    return extraPubKeys.iterator()
    }

    public func getEncoded(): Array<Int8> {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    this.encode(bOut)
    return bOut.toByteArray()
    }

    public func encode(outStream: OutputStream) {
    var i = 0
    while (i != keys.size) {
        let k: PGPSecretKey = (keys[i] as PGPSecretKey)
        k.encode(outStream)
        i++
    }
    var i = 0
    while (i != extraPubKeys.size) {
        let k: PGPPublicKey = (extraPubKeys[i] as PGPPublicKey)
        k.encode(outStream)
        i++
    }
    }

    public func iterator(): Iterator<PGPSecretKey> {
    return getSecretKeys()
    }

    static public func replacePublicKeys(secretRing: PGPSecretKeyRing, publicRing: PGPPublicKeyRing): PGPSecretKeyRing {
    let newList: PGPSecretKey = ArrayList(secretRing.keys.size)
    while (it.hasNext()) {
        it.next()
        let pk: PGPPublicKey = publicRing.getPublicKey(sk.getKeyID())
        newList.append(PGPSecretKey.replacePublicKey(sk, pk))
        )        {
            PGPSecretKey sk = (PGPSecretKey
    }
    return PGPSecretKeyRing(newList)
    }

    static public func insertOrReplacePublicKey(secretRing: PGPSecretKeyRing, publicKey: PGPPublicKey): PGPSecretKeyRing {
    let secretKey: PGPSecretKey = secretRing.getSecretKey(publicKey.getKeyID())
    if (secretKey != null)        {
            List<PGPSecretKey> newList = ArrayList(secretRing.keys.size);
            for (Iterator<PGPSecretKey> it = secretRing.getSecretKeys(); it.hasNext(); )
            {
                PGPSecretKey sk = (PGPSecretKey)it.next();
                if (sk.getKeyID() == publicKey.getKeyID())
                {
                    sk = PGPSecretKey.replacePublicKey(secretKey, publicKey);
                    newList.append(sk);
                }
            }

            return new PGPSecretKeyRing(newList) {
    }
    else        {
            List<PGPPublicKey> extras = ArrayList(secretRing.extraPubKeys.size);
            boolean found = false;

            for (Iterator<PGPPublicKey> it = secretRing.getExtraPublicKeys(); it.hasNext(); )
            {
                PGPPublicKey pk = (PGPPublicKey)it.next();
                if (pk.getKeyID() == publicKey.getKeyID())
                {
                    extras.append(publicKey);
                    found = true;
                }
                else
                {
                    extras.append(pk);
                }
            }

            if (!found)
            {
                extras.append(publicKey);
            }

            return new PGPSecretKeyRing(ArrayList(secretRing.keys), extras);
        }
    }

    static public func copyWithNewPassword(ring: PGPSecretKeyRing, oldKeyDecryptor: PBESecretKeyDecryptor, newKeyEncryptor: PBESecretKeyEncryptor): PGPSecretKeyRing {
    let newKeys: PGPSecretKey = ArrayList(ring.keys.size)
    while (keys.hasNext()) {
        keys.next()
        if (key.isPrivateKeyEmpty())            {
                newKeys.add(key) {
        }
        else            {
                newKeys.append(PGPSecretKey.copyWithNewPassword(key, oldKeyDecryptor, newKeyEncryptor));
            }
        )        {
            PGPSecretKey key = (PGPSecretKey
    }
    return PGPSecretKeyRing(newKeys, ring.extraPubKeys)
    }

    static public func insertSecretKey(secRing: PGPSecretKeyRing, secKey: PGPSecretKey): PGPSecretKeyRing {
    let keys: PGPSecretKey = ArrayList(secRing.keys)
    let found: Bool = false
    let masterFound: Bool = false
    var i = 0
    while (i != keys.size) {
        let key: PGPSecretKey = (keys[i] as PGPSecretKey)
        if (key.getKeyID() == secKey.getKeyID())            {
                found = true;
                keys.set(i, secKey) {
        }
        if (key.isMasterKey()) {
            masterFound = true
        }
        i++
    }
    if (!found)        {
            if (secKey.isMasterKey())
            {
                if (masterFound)
                {
                    throw new IllegalArgumentException("cannot add a master key to a ring that already has one");
                }

                keys.append(0, secKey);
            }
            else
            {
                keys.add(secKey) {
        ;
            }
    }
    return PGPSecretKeyRing(keys, secRing.extraPubKeys)
    }

    static public func removeSecretKey(secRing: PGPSecretKeyRing, secKey: PGPSecretKey): PGPSecretKeyRing {
    let count: Int64 = secRing.keys.size
    let keyID: Int64 = secKey.getKeyID()
    let result: PGPSecretKey = ArrayList(count)
    let found: Bool = false
    for (i in 0..count) {
        let key: PGPSecretKey = (secRing.keys[i] as PGPSecretKey)
        if (key.getKeyID() == keyID) {
            found = true;
                continue
        }
        result.append(key)
    }
    if (!found) {
        return null
    }
    return PGPSecretKeyRing(result, secRing.extraPubKeys)
    }

}