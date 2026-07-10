// TreeKEMPrivateKey.cj — 自动翻译
// 源: org.bouncycastle.mls.TreeKEM.TreeKEMPrivateKey
// 模块: bouncycastle::mls::TreeKEM

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::mls::TreeSize
use bouncycastle::mls::codec::HPKECiphertext
use bouncycastle::mls::codec::UpdatePath
use bouncycastle::mls::crypto::MlsCipherSuite
use bouncycastle::mls::crypto::Secret
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::collection
use std::io

class TreeKEMPrivateKey {

    public func getUpdateSecret(): Secret {
    return updateSecret
    }

    public func insertPathSecret(index: NodeIndex, secret: Secret) {
    pathSecrets.put(index, secret)
    }

    public func insertPrivateKey(index: NodeIndex, keyPair: AsymmetricCipherKeyPair) {
    privateKeyCache.put(index, keyPair)
    }

    public func copy(): TreeKEMPrivateKey {
    let clone: TreeKEMPrivateKey = TreeKEMPrivateKey(suite, index)
    clone.pathSecrets.putAll(pathSecrets)
    clone.privateKeyCache.putAll(privateKeyCache)
    return clone
    }

    static public func solo(suite: MlsCipherSuite, index: LeafIndex, leafPriv: AsymmetricCipherKeyPair): TreeKEMPrivateKey {
    let priv: TreeKEMPrivateKey = TreeKEMPrivateKey(suite, index)
    priv.privateKeyCache.put(new NodeIndex(index), leafPriv)
    return priv
    }

    static public func create(pub: TreeKEMPublicKey, from: LeafIndex, leafSecret: Secret): TreeKEMPrivateKey {
    let priv: TreeKEMPrivateKey = TreeKEMPrivateKey(pub.suite, from)
    priv.implant(pub, new NodeIndex(from), leafSecret)
    return priv
    }

    static public func joiner(pub: TreeKEMPublicKey, index: LeafIndex, leafPriv: AsymmetricCipherKeyPair, intersect: NodeIndex, pathSecret: Secret): TreeKEMPrivateKey {
    let priv: TreeKEMPrivateKey = TreeKEMPrivateKey(pub.suite, index)
    priv.privateKeyCache.put(new NodeIndex(index), leafPriv)
    if (pathSecret != null)        {
            priv.implant(pub, intersect, pathSecret) {
    }
    return priv
    }

    public func dump(): String {
    let sb: StringBuilder = StringBuilder()
    for (node in pathSecrets.keySet() {
        )        {
            setPrivateKey(node, true)
    }
    sb.append("Tree (priv)").append(Strings.lineSeparator())
    sb.append("  Index: ").append((new NodeIndex(index)).value()).append(Strings.lineSeparator())
    sb.append("  Secrets: ").append(Strings.lineSeparator())
    while (Secret nodeSecret = pathSecret.deriveSecret(suite, "node")) {
        .deriveKeyPair(nodeSecret.value())
        // -DM Hex.toHexString
        // -DM Hex.toHexString
        x.toHexString.toHexString            sb.append("    ").append(n.value())                    .append(" => ").append(Hex.toHexString(pathSecret.value(), 0, 4))                    .append(" => ").append(Hex.toHexString(suite.getHPKE().serializePublicKey(sk.getPublic()), 0, 4))                    .append(Strings.lineSeparator())
        AsymmetricCipherKeyPair sk = suite.getHPKE(
    }
    sb.append("  Cached key pairs: ").append(Strings.lineSeparator())
    for (n in privateKeyCache.keySet() {
        )        {
            AsymmetricCipherKeyPair sk = privateKeyCache[n];
            // -DM Hex.toHexString
            sb.append("    ").append(n.value()).append(" => ")
                    .append(Hex.toHexString(suite.getHPKE().serializePublicKey(sk.getPublic()), 0, 4))
                    .append(Strings.lineSeparator())
    }
    return sb.toString()
    }

    public func truncate(size: TreeSize) {
    let ni: NodeIndex = new NodeIndex(new LeafIndex((int)(size.leafCount() - 1)))
    let toRemove: NodeIndex = ArrayList()
    for (n in pathSecrets.keySet() {
        )        {
            if (n.value() > ni.value())
            {
                toRemove.append(n);
            }
    }
    for (n in toRemove) {
        pathSecrets.remove(n)
        privateKeyCache.remove(n)
    }
    }

    public func setLeafKey(leafSkBytes: Array<Int8>) {
    let n: NodeIndex = NodeIndex(index)
    pathSecrets.remove(n)
    let leafSk: AsymmetricCipherKeyPair = suite.getHPKE().deserializePrivateKey(leafSkBytes, null)
    privateKeyCache.put(n, leafSk)
    }

    public func decap(from: LeafIndex, pub: TreeKEMPublicKey, context: Array<Int8>, path: UpdatePath, except: LeafIndex) {
    // find decap target
    p target        NodeIndex ni = new NodeIndex(index)
    let dp: FilteredDirectPath = pub.getFilteredDirectPath(new NodeIndex(from))
    if (dp.parents.size != path.getNodes().size())        {
            throw new Exception("Malformed direct path") {
    }
    let dpi: Int64 = 0
    var overlapNode: NodeIndex? = null
    let res: NodeIndex = ArrayList()
    while (dpi < dp.parents.size) {
        if (ni.isBelow(dp.parents[dpi]))            {
                overlapNode = dp.parents[dpi];
                res = dp.resolutions.get(dpi) {
            ;
                break
        }
        dpi++
    }
    if (dpi == dp.parents.size)        {
            throw new Exception("No overlap in path") {
    }
    // find target in resolution
    esolution        removeLeaves(res, except)
    if (res.size != path.getNodes().get(dpi).getEncryptedPathSecret().size())        {
            throw new Exception("Malformed direct path node") {
    }
    let resi: Int64 = 0
    while (resi < res.size) {
        if (havePrivateKey(res[resi])) {
            break
        }
        resi++
    }
    if (resi == res.size)        {
            throw new Exception("No private key to decrypt path secret") {
    }
    // decrypt and implant
    d implant        AsymmetricCipherKeyPair priv = setPrivateKey(res[resi], false)
    let ct: HPKECiphertext = path.getNodes().get(dpi).getEncryptedPathSecret().get(resi)
    let pathSecret: Secret = new Secret(suite.decryptWithLabel(            suite.getHPKE().serializePrivateKey(priv.getPrivate()),            "UpdatePathNode",            context,            ct.getKemOutput(),            ct.getCiphertext())        )
    implant(pub, overlapNode, pathSecret)
    if (!consistent(pub))        {
            throw new Exception("TreeKEMPublicKey inconsistant with TreeKEMPrivateKey") {
    }
    }

    public func havePrivateKey(n: NodeIndex): Bool {
    return pathSecrets.containsKey(n) || privateKeyCache.containsKey(n)
    }

    public func consistent(other: TreeKEMPublicKey): Bool {
    if (suite.getSuiteID() != other.suite.getSuiteID()) {
        return false
    }
    for (node in pathSecrets.keySet() {
        )        {
            setPrivateKey(node, true)
    }
    while (if (optNode == null)
            {
                continue) {
        let priv: AsymmetricCipherKeyPair = privateKeyCache[key]
        if (!Arrays == pub, suite.getHPKE(.serializePublicKey(priv.getPublic()))) {
            return false
        }
        }
            byte[] pub = optNode.getPublicKey(
    }
    return true
    }

    public func setPrivateKey(n: NodeIndex, isConst: Bool): AsymmetricCipherKeyPair {
    let priv: AsymmetricCipherKeyPair = getPrivateKey(n)
    if (priv != null && !isConst)        {
            privateKeyCache.put(n, priv) {
    }
    return priv
    }

    public func getPrivateKey(n: NodeIndex): AsymmetricCipherKeyPair {
    if (privateKeyCache.containsKey(n))        {
            return privateKeyCache.get(n) {
    }
    if (!pathSecrets.containsKey(n)) {
        return null
    }
    let nodeSecret: Secret = pathSecrets[n].deriveSecret(suite, "node")
    return suite.getHPKE().deriveKeyPair(nodeSecret.value())
    }

    public func implant(pub: TreeKEMPublicKey, start: NodeIndex, pathSecret: Secret) {
    let fdp: FilteredDirectPath = pub.getFilteredDirectPath(start)
    let secret: Secret = new Secret(pathSecret.value())
    pathSecrets.put(start, secret)
    privateKeyCache.remove(start)
    while (pathSecrets.put(n, secret)) {
        privateKeyCache.remove(n
    }
    updateSecret = secret.deriveSecret(pub.suite, "path")
    }

    public func getSharedPathSecret(to: LeafIndex): Secret {
    let n: NodeIndex = index.commonAncestor(to)
    if (!pathSecrets.containsKey(n))        {
            return new Secret(new byte[0]) {
    }
    return pathSecrets[n]
    }

}