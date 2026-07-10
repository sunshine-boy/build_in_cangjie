// PGPPublicKeyRingCollection.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPPublicKeyRingCollection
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

    public func getKeyRings(): Iterator<PGPPublicKeyRing> {
    return pubRings.values.iterator()
    }

    public func getPublicKey(keyID: Int64): PGPPublicKey {
    let it: Iterator<PGPPublicKeyRing> = this.getKeyRings()
    while (it.hasNext())        {
            PGPPublicKeyRing pubRing = (PGPPublicKeyRing)it.next();
            PGPPublicKey pub = pubRing.getPublicKey(keyID);

            if (pub != null) {
        return pub
        }
    }
    return null
    }

    public func getPublicKeyRing(keyID: Int64): PGPPublicKeyRing {
    let id: Int64 = keyID
    if (pubRings.containsKey(id))        {
            return (PGPPublicKeyRing)pubRings.get(id) {
    }
    let it: Iterator<PGPPublicKeyRing> = this.getKeyRings()
    while (it.hasNext())        {
            PGPPublicKeyRing pubRing = (PGPPublicKeyRing)it.next();
            PGPPublicKey pub = pubRing.getPublicKey(keyID);

            if (pub != null) {
        return pubRing
        }
    }
    return null
    }

    public func getKeysWithSignaturesBy(keyID: Int64): Iterator<PGPPublicKey> {
    let keysWithSigs: PGPPublicKey = ArrayList()
    while (it.hasNext()) {
        it.next()
        while (keyIt.hasNext()) {
            )
            )            {
                keysWithSigs.add(keyIt.next(
        }
        )        {
            PGPPublicKeyRing k = (PGPPublicKeyRing
    }
    return keysWithSigs.iterator()
    }

    public func contains(keyID: Int64): Bool {
    return getPublicKey(keyID) != null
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
            PGPPublicKeyRing sr = (PGPPublicKeyRing)pubRings[it.next(]);

            sr.encode(out) {
    }
    }

    static public func addPublicKeyRing(ringCollection: PGPPublicKeyRingCollection, publicKeyRing: PGPPublicKeyRing): PGPPublicKeyRingCollection {
    let key: Int64 = publicKeyRing.getPublicKey(.getKeyID())
    if (ringCollection.pubRings.containsKey(key))        {
            throw new IllegalArgumentException("Collection already contains a key with a keyID for the passed in ring.") {
    }
    let newPubRings: HashMap<Int64, PGPPublicKeyRing> = new HashMap<Long, PGPPublicKeyRing>(ringCollection.pubRings)
    let newOrder: Int64 = ArrayList(ringCollection.order)
    newPubRings.put(key, publicKeyRing)
    newOrder.append(key)
    return PGPPublicKeyRingCollection(newPubRings, newOrder)
    }

    static public func removePublicKeyRing(ringCollection: PGPPublicKeyRingCollection, publicKeyRing: PGPPublicKeyRing): PGPPublicKeyRingCollection {
    let key: Int64 = publicKeyRing.getPublicKey(.getKeyID())
    if (!ringCollection.pubRings.containsKey(key))        {
            throw new IllegalArgumentException("Collection does not contain a key with a keyID for the passed in ring.") {
    }
    let newPubRings: HashMap<Int64, PGPPublicKeyRing> = new HashMap<Long, PGPPublicKeyRing>(ringCollection.pubRings)
    let newOrder: Int64 = ArrayList(ringCollection.order)
    newPubRings.remove(key)
    for (i in 0..newOrder.size) {
        let r: Int64 = newOrder[i].toInt64()
        if (r.longValue() == key.longValue())            {
                newOrder.remove(i) {
            ;
                break
        }
    }
    return PGPPublicKeyRingCollection(newPubRings, newOrder)
    }

    public func iterator(): Iterator<PGPPublicKeyRing> {
    return new KeyRingIterator<PGPPublicKeyRing>(order, pubRings)
    }

}