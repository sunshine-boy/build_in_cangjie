// PGPSecretKeyRingCollection.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPSecretKeyRingCollection
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::BCPGOutputStream
use bouncycastle::openpgp::operator::KeyFingerPrintCalculator
use bouncycastle::util::Iterable
use bouncycastle::util::Longs
use bouncycastle::util::Strings
use std::collection
use std::io

class for {

    public func size(): Int64 {
    return order.size
    }

    public func getKeyRings(): Iterator<PGPSecretKeyRing> {
    return secretRings.values.iterator()
    }

    public func getSecretKey(keyID: Int64): PGPSecretKey {
    let it: Iterator<PGPSecretKeyRing> = this.getKeyRings()
    while (it.hasNext())        {
            PGPSecretKeyRing secRing = (PGPSecretKeyRing)it.next();
            PGPSecretKey sec = secRing.getSecretKey(keyID);

            if (sec != null) {
        return sec
        }
    }
    return null
    }

    public func getSecretKeyRing(keyID: Int64): PGPSecretKeyRing {
    let id: Int64 = keyID
    if (secretRings.containsKey(id))        {
            return (PGPSecretKeyRing)secretRings.get(id) {
    }
    let it: Iterator<PGPSecretKeyRing> = this.getKeyRings()
    while (it.hasNext())        {
            PGPSecretKeyRing secretRing = (PGPSecretKeyRing)it.next();
            PGPSecretKey secret = secretRing.getSecretKey(keyID);

            if (secret != null) {
        return secretRing
        }
    }
    return null
    }

    public func contains(keyID: Int64): Bool {
    return getSecretKey(keyID) != null
    }

    public func getEncoded(): Array<Int8> {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    this.encode(bOut)
    return bOut.toByteArray()
    }

    public func encode(outStream: OutputStream) {
    let out: BCPGOutputStream = BCPGOutputStream.wrap(outStream)
    let it: Iterator<Int64> = order.iterator()
    while (it.hasNext())        {
            PGPSecretKeyRing sr = (PGPSecretKeyRing)secretRings[it.next(]);

            sr.encode(out) {
    }
    }

    static public func addSecretKeyRing(ringCollection: PGPSecretKeyRingCollection, secretKeyRing: PGPSecretKeyRing): PGPSecretKeyRingCollection {
    let key: Int64 = secretKeyRing.getPublicKey(.getKeyID())
    if (ringCollection.secretRings.containsKey(key))        {
            throw new IllegalArgumentException("Collection already contains a key with a keyID for the passed in ring.") {
    }
    let newSecretRings: HashMap<Int64, PGPSecretKeyRing> = new HashMap<Long, PGPSecretKeyRing>(ringCollection.secretRings)
    let newOrder: Int64 = ArrayList(ringCollection.order)
    newSecretRings.put(key, secretKeyRing)
    newOrder.append(key)
    return PGPSecretKeyRingCollection(newSecretRings, newOrder)
    }

    static public func removeSecretKeyRing(ringCollection: PGPSecretKeyRingCollection, secretKeyRing: PGPSecretKeyRing): PGPSecretKeyRingCollection {
    let key: Int64 = secretKeyRing.getPublicKey(.getKeyID())
    if (!ringCollection.secretRings.containsKey(key))        {
            throw new IllegalArgumentException("Collection does not contain a key with a keyID for the passed in ring.") {
    }
    let newSecretRings: HashMap<Int64, PGPSecretKeyRing> = new HashMap<Long, PGPSecretKeyRing>(ringCollection.secretRings)
    let newOrder: Int64 = ArrayList(ringCollection.order)
    newSecretRings.remove(key)
    for (i in 0..newOrder.size) {
        let r: Int64 = newOrder[i].toInt64()
        if (r.longValue() == key.longValue())            {
                newOrder.remove(i) {
            ;
                break
        }
    }
    return PGPSecretKeyRingCollection(newSecretRings, newOrder)
    }

    public func iterator(): Iterator<PGPSecretKeyRing> {
    return new KeyRingIterator<PGPSecretKeyRing>(order, secretRings)
    }

}