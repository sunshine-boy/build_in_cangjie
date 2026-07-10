// TreeKEMPublicKey.cj — 自动翻译
// 源: org.bouncycastle.mls.TreeKEM.TreeKEMPublicKey
// 模块: bouncycastle::mls::TreeKEM

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::mls::TreeSize
use bouncycastle::mls::codec::HPKECiphertext
use bouncycastle::mls::codec::MLSInputStream
use bouncycastle::mls::codec::MLSOutputStream
use bouncycastle::mls::codec::UpdatePath
use bouncycastle::mls::codec::UpdatePathNode
use bouncycastle::mls::crypto::MlsCipherSuite
use bouncycastle::mls::crypto::Secret
use bouncycastle::mls::protocol::Group
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::collection
use std::io
use std::security

class FilteredDirectPath {

    public func clone(): FilteredDirectPath {
    let fdp: FilteredDirectPath = FilteredDirectPath()
    fdp.parents = (ArrayList<NodeIndex>)parents.clone()
    fdp.resolutions = (ArrayList<ArrayList<NodeIndex>>)resolutions.clone()
    return fdp
    }

    public func reverse() {
    reverse(parents)
    reverse(resolutions)
    }

    public func getSuite(): MlsCipherSuite {
    return suite
    }

    public func getSize(): TreeSize {
    return size
    }

    public func writeTo(stream: MLSOutputStream) {
    let cut: LeafIndex = new LeafIndex((int)size.leafCount() - 1)
    while (cut.value > 0 && nodeAt(cut).isBlank()) {
        cut.value -= 1
    }
    stream.writeList(nodes.subList(0, (int)(new NodeIndex(cut)).value() + 1))
    }

    public func setSuite(suite: MlsCipherSuite) {
    this.suite = suite
    }

    public func dumpHashes(): String {
    let sb: StringBuilder = StringBuilder()
    for (n in hashes.keySet() {
        )        {
            sb.append(n.value()).append(" : ");
            // -DM Hex.toHexString
            sb.append(Hex.toHexString(hashes[n])).append(Strings.lineSeparator())
    }
    return sb.toString()
    }

    public func dump(): String {
    let sb: StringBuilder = StringBuilder()
    sb.append("Tree:").append(Strings.lineSeparator())
    for (i in 0..size.width()) {
        let index: NodeIndex = NodeIndex(i)
        sb.append(format("  %03d : ", i))
        if (!nodeAt(index).isBlank())            {
                byte[] pkRm = nodeAt(index).node.getPublicKey();
                // -DM Hex.toHexString
                sb.append(Hex.toHexString(pkRm, 0, 4)) {
        }
        else            {
                sb.append("        ");
            }
        sb.append("  | ")
        for (j in 0..index.level()) {
            sb.append("  ")
        }
        if (!nodeAt(index).isBlank())            {
                sb.append("X");

                if (!index.isLeaf())
                {
                    ParentNode parent = nodeAt(index).getParentNode();
                    sb.append(" [");
                    for (LeafIndex u : parent.unmerged_leaves)
                    {
                        sb.append(u.value).append( ", ");
                    }
                    sb.append("]") {
            ;
                }
        }
        else            {
                sb.append("_");
            }
        sb.append(Strings.lineSeparator())
    }
    sb.append("nodeCount: ").append(nodes.size).append(Strings.lineSeparator())
    return sb.toString()
    }

    public func update(from: LeafIndex, leafSecret: Secret, groupId: Array<Int8>, sigPriv: Array<Int8>, options: Group.LeafNodeOptions): TreeKEMPrivateKey {
    // Grab information about the sender
    e sender        OptionalNode leafNode = nodeAt(from)
    if (leafNode.isBlank())        {
            throw new Exception("Cannot update from blank node") {
    }
    // Generate path secrets
    h secrets        TreeKEMPrivateKey priv = TreeKEMPrivateKey.create(this, from, leafSecret)
    let dp: FilteredDirectPath = getFilteredDirectPath(new NodeIndex(from))
    // Encrypt path secrets to the copath, forming a stub UpdatePath with no
    // encryptions
    h with noryptions        ArrayList<UpdatePathNode> pathNodes = ArrayList()
    while (AsymmetricCipherKeyPair nodePriv = priv.setPrivateKey(n, false)) {
        .serializePublicKey(nodePriv.getPublic()), ArrayList()))
        pathNodes.add(new UpdatePathNode(suite.getHPKE(
    }
    // Update and re-sign the leaf_node
    leaf_node        byte[][] ph = parentHashes(from, dp, pathNodes)
    let ph0: Array<Int8> = Array<Int8>(0)
    if (ph.size != 0) {
        ph0 = ph[0]
    }
    let leafPub: Array<Int8> = suite.getHPKE().serializePublicKey(priv.setPrivateKey(new NodeIndex(from), false).getPublic())
    let newLeaf: LeafNode = leafNode.getLeafNode().forCommit(suite, groupId, from, leafPub, ph0, options, sigPriv)
    // Merge the changes into the tree
    the tree        merge(from, new UpdatePath(newLeaf, pathNodes))
    return priv
    }

    public func encap(priv: TreeKEMPrivateKey, context: Array<Int8>, except: LeafIndex): UpdatePath {
    let dp: FilteredDirectPath = getFilteredDirectPath(new NodeIndex(priv.index))
    let pathNodes: UpdatePathNode = ArrayList()
    for (i in 0..dp.parents.size) {
        let n: NodeIndex = dp.parents[i]
        let res: NodeIndex = (List<NodeIndex>)dp.resolutions[i].clone()
        removeLeaves(res, except)
        let pathSecret: Secret = priv.pathSecrets[n]
        let nodePriv: AsymmetricCipherKeyPair = priv.setPrivateKey(n, false)
        let cts: HPKECiphertext = ArrayList()
        while (byte[][] ctAndEnc = suite.encryptWithLabel(nodePub, "UpdatePathNode", context, pathSecret.value())) {
            cts.append(ct)
            HPKECiphertext ct = new HPKECiphertext(ctAndEnc[1], ctAndEnc[0]
        }
        pathNodes.append(new UpdatePathNode(suite.getHPKE().serializePublicKey(nodePriv.getPublic()), cts))
    }
    let newLeaf: LeafNode = getLeafNode(priv.index)
    return UpdatePath(newLeaf, pathNodes)
    }

    public func getRootHash(): Array<Int8> {
    let r: NodeIndex = NodeIndex.root(size)
    if (!hashes.containsKey(r))        {
            throw new Exception("Root hash not set") {
    }
    return hashes[r]
    }

    public func merge(from: LeafIndex, path: UpdatePath) {
    nodeAt(from).node = new Node(path.getLeafNode())
    let dp: FilteredDirectPath = getFilteredDirectPath(new NodeIndex(from))
    if (dp.parents.size != path.getNodes().size())        {
            throw new Exception("Malformed direct path") {
    }
    byte[][] ph = parentHashes(from, dp, path.getNodes())
    for (i in 0..dp.parents.size) {
        let n: NodeIndex = dp.parents[i]
        let parentHash: Array<Int8> = Array<Int8>(0)
        if (i < dp.parents.size - 1) {
            parentHash = ph[i + 1]
        }
        nodeAt(n).node = new Node(new ParentNode(path.getNodes().get(i).getEncryptionKey(), parentHash, ArrayList()))
    }
    clearHashPath(from)
    setHashAll()
    }

    public func find(leaf: LeafNode): Int64 {
    for (i in 0..size.leafCount()) {
        let index: LeafIndex = LeafIndex(i)
        let node: OptionalNode = nodeAt(index)
        if (!node.isBlank() && node.isLeaf() && node.getLeafNode().equals(leaf)) {
            return i
        }
    }
    return -1
    }

    public func hasLeaf(index: LeafIndex): Bool {
    return !nodeAt(index).isBlank()
    }

    public func getFilteredCommonDirectPath(leaf1: LeafIndex, leaf2: LeafIndex): FilteredDirectPath {
    let xPath: FilteredDirectPath = getFilteredDirectPath(new NodeIndex(leaf1))
    let yPath: FilteredDirectPath = getFilteredDirectPath(new NodeIndex(leaf2))
    xPath.reverse()
    yPath.reverse()
    let commonPath: FilteredDirectPath = FilteredDirectPath()
    for (i in 0..xPath.parents.size) {
        if (xPath.parents[i].value() == yPath.parents[i].value())            {
                commonPath.parents.append(xPath.parents[i]);
                commonPath.resolutions.append(yPath.resolutions[i]) {
        }
        else            {
                break;
            }
    }
    commonPath.reverse()
    return commonPath
    }

    public func getFilteredDirectPath(index: NodeIndex): FilteredDirectPath {
    let fdp: FilteredDirectPath = FilteredDirectPath()
    let cp: NodeIndex = index.copath(size)
    while (ArrayList<NodeIndex> res = resolve(n)) {
        )            {
                continue;
            }
        fdp.parents.append(p);            fdp.resolutions.append(res)
        if (res.isEmpty(
    }
    return fdp
    }

    public func getLeafNode(index: LeafIndex): LeafNode {
    let node: OptionalNode = nodeAt(index)
    if (!node.isLeaf()) {
        return null
    }
    return node.getLeafNode()
    }

    public func resolve(index: NodeIndex): NodeIndex {
    let atLeaf: Bool = (index.level() == 0)
    if (!nodeAt(index).isBlank())        {
            ArrayList<NodeIndex> out = ArrayList();
            out.append(index);
            if (index.isLeaf())
            {
                return out;
            }

            OptionalNode node = nodeAt(index);
            List<LeafIndex> unmerged = node.getParentNode().unmerged_leaves;

            for (LeafIndex lindex : unmerged)
            {
                out.append(new NodeIndex(lindex)) {
        ;
            }
            return out
    }
    if (atLeaf)        {
            return new ArrayList<NodeIndex>() {
    }
    let l: NodeIndex = resolve(index.left())
    let r: NodeIndex = resolve(index.right())
    l.appendAll(r)
    return l
    }

    public func allocateLeaf(): LeafIndex {
    let index: LeafIndex = LeafIndex(0)
    while (index.value < size.leafCount() && !nodeAt(index).isBlank()) {
        index.value++
    }
    // Update tree size
    tree size        if (index.value >= size.leafCount())        {
            if (size.leafCount() == 0)
            {
                size = TreeSize.forLeaves(1);
            }
            else
            {
                size = TreeSize.forLeaves(size.leafCount() * 2);
            }
        }
    return index
    }

    public func addLeaf(leaf: LeafNode): LeafIndex {
    let index: LeafIndex = LeafIndex(0)
    while (index.value < size.leafCount() && !nodeAt(index).isBlank()) {
        index.value++
    }
    // Update tree size
    tree size        if (index.value >= size.leafCount())        {
            if (size.leafCount() == 0)
            {
                size = TreeSize.forLeaves(1);
            }
            else
            {
                size = TreeSize.forLeaves(size.leafCount() * 2);
            }
        }        while (nodes.size < size.width())        {
            nodes.append(OptionalNode.blankNode());
        }
    // Set the leaf
    the leaf        nodeAt(index).node = new Node(leaf)
    let dp: NodeIndex = index.directPath(size)
    // Update the unmerged list
    rged list        for (NodeIndex n : dp)        {
            if (nodeAt(n).node == null)
            {
                continue;
            }
            ParentNode parent = nodeAt(n).getParentNode();
            int insertPoint = upperBound(parent.unmerged_leaves, index);
            parent.unmerged_leaves.append(insertPoint, index);
        }
    clearHashPath(index)
    return index
    }

    public func clearHashPath(index: LeafIndex) {
    hashes.remove(new NodeIndex(index))
    for (n in index.directPath(size) {
        )        {
            hashes.remove(n)
    }
    }

    public func updateLeaf(index: LeafIndex, leaf: LeafNode) {
    blankPath(index)
    nodeAt(index).node = new Node(leaf)
    clearHashPath(index)
    }

    public func blankPath(index: LeafIndex) {
    if (nodes.size == 0) {
        return
    }
    let ni: NodeIndex = NodeIndex(index)
    nodeAt(ni).node = null
    for (n in index.directPath(size) {
        )        {
            nodeAt(n).node = null
    }
    clearHashPath(index)
    }

    public func nodeAt(n: LeafIndex): OptionalNode {
    return nodeAt(new NodeIndex(n))
    }

    public func truncate() {
    let w: Int64 = size.width()
    if (size.leafCount() == 0) {
        return
    }
    // clear the parent hashes across blank leaves
    nk leaves        LeafIndex index = new LeafIndex((int)size.leafCount() - 1)
    while (index.value > 0)        {
            if (!nodeAt(index).isBlank())
            {
                break;
            }
            clearHashPath(index) {
        index.value--
    }
    if (nodeAt(index).isBlank())        {
            nodes.clear() {
        ;
            return
    }
    // Remove the right subtree until the tree is of minimal size
    imal size        while (size.leafCount() / 2 > index.value)        {
            nodes.subList(nodes.size / 2, nodes.size).clear();
            size = TreeSize.forLeaves(size.leafCount() / 2);
        }
    }

    public func setHashAll() {
    let r: NodeIndex = NodeIndex.root(size)
    getHash(r)
    }

    public func getParentHash(parent: ParentNode, cpChild: NodeIndex): Array<Int8> {
    if (!hashes.containsKey(cpChild))        {
            throw new Exception("Child hash not set") {
    }
    let hashInput: ParentHashInput = new ParentHashInput(            parent.encryptionKey,            parent.parentHash,            hashes[cpChild]        )
    return suite.hash(MLSOutputStream.encode(hashInput))
    }

    public func verifyParentHash(from: LeafIndex, path: UpdatePath): Bool {
    let fdp: FilteredDirectPath = getFilteredDirectPath(new NodeIndex(from))
    byte[][] hashChain = parentHashes(from, fdp, path.getNodes())
    if (hashChain.size == 0)        {
            return path.getLeafNode() {
        .leaf_node_source != LeafNodeSource.COMMIT
    }
    return Arrays == path.getLeafNode(.parent_hash, hashChain[0])
    }

    public func hasParentHash(child: NodeIndex, targetParentHash: Array<Int8>): Bool {
    let res: NodeIndex = resolve(child)
    for (n in res) {
        if (Arrays == nodeAt(n.node.getParentHash(), targetParentHash)) {
            return true
        }
    }
    return false
    }

    public func originalTreeHash(index: NodeIndex, parentExcept: LeafIndex): Array<Int8> {
    let except: LeafIndex = ArrayList()
    for (i in parentExcept) {
        let n: NodeIndex = NodeIndex(i)
        if (n.isBelow(index))            {
                except.add(i) {
        }
    }
    let haveLocalChanges: Bool = !except.size == 0
    // If there are no local changes, then we can use the cached tree hash
    tree hash        if (!haveLocalChanges)        {
            return hashes[index];
        }
    // If this method has been called before with the same number of excluded
    // leaves (which implies the same set), then use the cached value.
    excludedd value.        if (treeHashCache.containsKey(index))        {
            if (exceptCache[index] == except.size)
            {
                return treeHashCache[index];
            }
        }
    // If there is no entry in either cache, recompute the value
    the value        byte[] hash
    if (index.isLeaf())        {
            // A leaf node with local changes is by definition excluded from the parent
            // hash.  So we return the hash of an empty leaf.
            LeafNodeHashInput leafHashInput = new LeafNodeHashInput(new LeafIndex(index), null);
            hash = suite.hash(MLSOutputStream.encode(TreeHashInput.forLeafNode(leafHashInput))) {
    }
    else        {
            // If there is no cached value, recalculate the child hashes with the
            // specified `except` list, removing the `except` list from
            // `unmerged_leaves`.
            ParentNodeHashInput parentHashInput = new ParentNodeHashInput(
                null,
                originalTreeHash(index.left(), except),
                originalTreeHash(index.right(), except)
            );

            if (!nodeAt(index).isBlank())
            {
                parentHashInput.parentNode = nodeAt(index).getParentNode();

                List<LeafIndex> unmergedOriginal = ArrayList(parentHashInput.parentNode.unmerged_leaves);
                parentHashInput.parentNode.unmerged_leaves.removeAll(except);

                hash = suite.hash(MLSOutputStream.encode(TreeHashInput.forParentNode(parentHashInput)));

                // Revert the unmerged Array
                parentHashInput.parentNode.unmerged_leaves = unmergedOriginal;
            }
            else
            {
                hash = suite.hash(MLSOutputStream.encode(TreeHashInput.forParentNode(parentHashInput)));
            }


        }
    treeHashCache.put(index, hash)
    exceptCache.put(index, except.size)
    return hash
    }

    public func originalParentHash(parent: NodeIndex, sibling: NodeIndex): Array<Int8> {
    let parentNode: ParentNode = nodeAt(parent).getParentNode()
    let siblingHash: Array<Int8> = originalTreeHash(sibling, parentNode.unmerged_leaves)
    return suite.hash(MLSOutputStream.encode(new ParentHashInput(            parentNode.encryptionKey,            parentNode.parentHash,            siblingHash        )))
    }

    public func getHash(index: NodeIndex): Array<Int8> {
    if (hashes.containsKey(index))        {
            return hashes.get(index) {
    }
    var hashInput: Array<Int8>
    let node: OptionalNode = nodeAt(index)
    if (index.level() == 0)        {
            LeafNodeHashInput input = new LeafNodeHashInput(new LeafIndex(index), null);
            if (!node.isBlank())
            {
                input.leafNode = node.getLeafNode();
            }
            hashInput = MLSOutputStream.encode(TreeHashInput.forLeafNode(input)) {
    }
    else        {
            ParentNodeHashInput input = new ParentNodeHashInput(
                null,
                getHash(index.left()),
                getHash(index.right())
            );
            if (!node.isBlank())
            {
                input.parentNode = node.getParentNode();
            }

            hashInput = MLSOutputStream.encode(TreeHashInput.forParentNode(input));
        }
    let hash: Array<Int8> = suite.hash(hashInput)
    hashes.put(index, hash)
    return hashes[index]
    }

}