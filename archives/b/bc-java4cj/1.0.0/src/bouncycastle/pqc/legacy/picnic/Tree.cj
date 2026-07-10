// Tree.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.picnic.Tree
// 模块: bouncycastle::pqc::legacy::picnic

use bouncycastle::util::Arrays
use bouncycastle::util::Pack

class Tree {

    public func getLeavesOffset(): Int64 {
    return this.numNodes - this.numLeaves
    }

    public func buildMerkleTree(leafData: Array<Array<Int8>>, salt: Array<Int8>) {
    let firstLeaf: Int64 = this.numNodes - this.numLeaves
    // Copy data to the leaves. The actual data being committed to has already been
         * hashed, according to the spec.
    e spec. */        for (int i = 0; i < this.numLeaves; i++)        {
            if (leafData[i] != null)
            {
                Array::copyOf(leafData[i],  this.dataSize);
                this.haveNode[firstLeaf + i] = true;
            }
        }
    // Starting at the leaves, work up the tree, computing the hashes for intermediate nodes
    nodes */        for (int i = this.numNodes; i > 0; i--)        {
            computeParentHash(i, salt);
        }
    }

    public func verifyMerkleTree(leafData: Array<Array<Int8>>, salt: Array<Int8>): Int64 {
    let firstLeaf: Int64 = this.numNodes - this.numLeaves
    // Copy the leaf data, where we have it. The actual data being committed to has already been
         * hashed, according to the spec.
    e spec. */        for (int i = 0; i < this.numLeaves; i++)        {
            if (leafData[i] != null)
            {
                if (this.haveNode[firstLeaf + i])
                {
                    return -1;  /* A leaf was assigned from the prover for a node we've recomputed */
                }

                if (leafData[i] != null)
                {
                    Array::copyOf(leafData[i],  this.dataSize);
                    this.haveNode[firstLeaf + i] = true;
                }
            }
        }

        /* At this point the tree has some of the leaves, and some intermediate nodes
         * Work up the tree, computing all nodes we don't have that are missing. */
        for (int i = this.numNodes; i > 0; i--)
        {
            computeParentHash(i, salt);
        }

        /* Fail if the root was not computed. */
        if (!this.haveNode[0])
        {
            return -1;
        }
        return 0
    }

    public func reconstructSeeds(hideList: Array<Int64>, hideListSize: Int64, input: Array<Int8>, inputLen: Int64, salt: Array<Int8>, repIndex: Int64): Int64 {
    let ret: Int64 = 0
    //        if (inputLen > INT_MAX) {
    {
//            return -1;
//        }
    let inLen: Int64 = inputLen
    let revealedSize: Array<Int64> = Array<Int64>(1)
    revealedSize[0] = 0
    let revealed: Array<Int64> = this.getRevealedNodes(hideList, hideListSize, revealedSize)
    for (i in 0..revealedSize[0]) {
        inLen -= engine.seedSizeBytes
        if (inLen < 0) {
            return -1
        }
        Array::copyOf(input,  engine.seedSizeBytes)
        this.haveNode[revealed[i]] = true
    }
    expandSeeds(salt, repIndex)
    return ret
    }

    public func openMerkleTree(missingLeaves: Array<Int64>, missingLeavesSize: Int64, outputSizeBytes: Array<Int64>): Array<Int8> {
    let revealedSize: Array<Int64> = Array<Int64>(1)
    let revealed: Array<Int64> = this.getRevealedMerkleNodes(missingLeaves, missingLeavesSize, revealedSize)
    // Serialize output
    output */        outputSizeBytes[0] = revealedSize[0] * this.dataSize
    let output: Array<Int8> = Array<Int8>(outputSizeBytes[0)
    let outputBase: Array<Int8> = output
    for (i in 0..revealedSize[0]) {
        Array::copyOf(this.nodes[revealed[i]],  this.dataSize)
    }
    return outputBase
    }

    public func getRevealedNodes(hideList: Array<Int64>, hideListSize: Int64, outputSize: Array<Int64>): Array<Int64> {
    // Compute paths up from hideList to root, store as sets of nodes
    nodes */        int pathLen = this.depth - 1
    // pathSets[i][0...hideListSize] stores the nodes in the path at depth i
         * for each of the leaf nodes in hideListSize
    ideListSize */        int[][] pathSets = new int[pathLen][hideListSize]
    // Compute the paths back to the root
    he root */        for (int i = 0; i < hideListSize; i++)        {
            int pos = 0;
            int node = hideList[i] + (this.numNodes - this.numLeaves); /* input lists leaf indexes, translate to nodes */
            pathSets[pos][i] = node;
            pos++;
            while ( (node = getParent(node)) != 0 )
            {
                pathSets[pos][i] = node;
                pos++;
            }
        }
    // Determine seeds to reveal
    s to reveal */        int[] revealed = new int[this.numLeaves]
    let revealedPos: Int64 = 0
    for (d in 0..pathLen) {
        for (i in 0..hideListSize) {
            if (!hasSibling(pathSets[d][i])) {
                continue
            }
            let sibling: Int64 = getSibling(pathSets[d][i])
            if (!contains(pathSets[d], hideListSize, sibling ))                {
                    // Determine the seed to reveal 
                    while(!hasRightChild(sibling) && !isLeafNode(sibling))
                    {
                        sibling = 2 * sibling + 1; // sibling = leftChild(sibling)
                    }
    
                    // Only reveal if we haven't already 
                    if (!contains(revealed, revealedPos, sibling))
                    {
                        revealed[revealedPos] = sibling;
                        revealedPos++;
                    }
                }
            }
        }
    
//        free(pathSets[0]);
//        free(pathSets) {
                ;
    
        outputSize[0] = revealedPos;
        return revealed
            }
        }
    }
    }

    public func getSibling(node: Int64): Int64 {
    //        assert(node < this.numNodes);
    //        assert(node != 0);
    //        assert(hasSibling(tree, node));
    if (isLeftChild(node))        {
            if (node + 1 < this.numNodes) {
        return node + 1
    }
    else {
        return 0;
            }
    }
    else        {
            return node - 1;
        }
    }

    public func isLeafNode(node: Int64): Bool {
    return (2 * node + 1 >= this.numNodes)
    }

    public func hasSibling(node: Int64): Bool {
    if (!exists(node)) {
        return false
    }
    if (isLeftChild(node) && !exists(node + 1)) {
        return false
    }
    return true
    }

    public func revealSeedsSize(hideList: Array<Int64>, hideListSize: Int64): Int64 {
    let numNodesRevealed: Array<Int64> = Array<Int64>(1)
    numNodesRevealed[0] = 0
    //        int[] revealed =
    getRevealedNodes(hideList, hideListSize, numNodesRevealed)
    return numNodesRevealed[0] * engine.seedSizeBytes
    }

    public func revealSeeds(hideList: Array<Int64>, hideListSize: Int64, output: Array<Int8>, outputSize: Int64): Int64 {
    //        byte[] outputBase = Arrays.clone(output);
    let revealedSize: Array<Int64> = Array<Int64>(1)
    revealedSize[0] = 0
    //        if (outputSize > Integer.MAX_VALUE)
    //        {
    //            return -1;
    //        }
    )        int outLen = outputSize;        int[] revealed = getRevealedNodes(hideList, hideListSize, revealedSize);        for (int i = 0
    i < revealedSize[0]
    i++)        {
            outLen -= engine.seedSizeBytes;
            if (outLen < 0)
            {
                return 0;
            }
            Array::copyOf(this.nodes[revealed[i]],  engine.seedSizeBytes);
        }
    return output.size - outLen
    }

    public func openMerkleTreeSize(missingLeaves: Array<Int64>, missingLeavesSize: Int64): Int64 {
    let revealedSize: Array<Int64> = Array<Int64>(1)
    //        int[] revealed =
    getRevealedMerkleNodes(missingLeaves, missingLeavesSize, revealedSize)
    return revealedSize[0] * engine.digestSizeBytes
    }

    public func getRevealedMerkleNodes(missingLeaves: Array<Int64>, missingLeavesSize: Int64, outputSize: Array<Int64>): Array<Int64> {
    let firstLeaf: Int64 = this.numNodes - this.numLeaves
    let missingNodes: Array<Bool> = Array<Bool>(this.numNodes)
    // Mark leaves that are missing
    missing */        for (int i = 0; i < missingLeavesSize; i++)        {
            missingNodes[firstLeaf + missingLeaves[i]] = true;
        }
    // For the nonleaf nodes, if both leaves are missing, mark it as missing too
    ing too */        int lastNonLeaf = getParent(this.numNodes - 1)
    var i = lastNonLeaf
    while (i > 0) {
        if (!exists(i)) {
            continue
        }
        if (exists( 2 * i + 2))            {
                if (missingNodes[2 * i + 1] && missingNodes[2 * i + 2]) {
            missingNodes[i] = true;
                }
        }
        else            {
                if (missingNodes[2 * i + 1])
                {
                    missingNodes[i] = true;
                }
            }
        i--
    }
    // For each missing leaf node, add the highest missing node on the path
         * back to the root to the set to be revealed
    evealed */        int[] revealed = new int[this.numLeaves]
    let pos: Int64 = 0
    for (i in 0..missingLeavesSize) {
        let node: Int64 = missingLeaves[i] + firstLeaf
        // input is leaf indexes, translate to nodes
        while (true) {
            if (!missingNodes[getParent(node)])            {
                if (!contains(revealed, pos, node)) {
                revealed[pos] = node;
                    pos++;
                }
                break
            }
            if (!((node = getParent(node)) != 0)) {
                break
            }
        }
    }
    // free(missingNodes);
    ngNodes);        outputSize[0] = pos;        return revealed
    }

    public func contains(list: Array<Int64>, len: Int64, value: Int64): Bool {
    for (i in 0..len) {
        if (list[i] == value) {
            return true
        }
    }
    return false
    }

    public func computeParentHash(child: Int64, salt: Array<Int8>) {
    if (!exists(child)) {
        return
    }
    let parent: Int64 = getParent(child)
    if (this.haveNode[parent]) {
        return
    }
    // Compute the hash for parent, if we have everything
    rything */        if (!this.haveNode[2 * parent + 1])        {
            return;
        }
    if (exists(2 * parent + 2) && !this.haveNode[2 * parent + 2]) {
        return
    }
    // Compute parent data = H(left child data || [right child data] || salt || parent idx)
    nt idx) */        engine.digest.update((byte) 3);        engine.digest.update(this.nodes[2 * parent + 1],0, engine.digestSizeBytes);        if (hasRightChild(parent))        {
            /* One node may not have a right child when there's an odd number of leaves */
            engine.digest.update(this.nodes[2 * parent + 2],0, engine.digestSizeBytes);
        }
        engine.digest.update(salt,0, PicnicEngine.saltSizeBytes);
        engine.digest.update(Pack.intToLittleEndian(parent), 0, 2);
        engine.digest.doFinal(this.nodes[parent], 0, engine.digestSizeBytes);
        this.haveNode[parent] = true
    }

    public func getLeaf(leafIndex: Int64): Array<Int8> {
    //        assert(leafIndex < this.numLeaves);
    let firstLeaf: Int64 = this.numNodes - this.numLeaves
    return this.nodes[firstLeaf + leafIndex]
    }

    public func addMerkleNodes(missingLeaves: Array<Int64>, missingLeavesSize: Int64, input: Array<Int8>, inputSize: Int64): Int64 {
    //        assert(missingLeavesSize < this.numLeaves);
    //        if (inputSize > INT_MAX) {
    {
//            return -1;
//        }
    let intLen: Int64 = inputSize
    let revealedSize: Array<Int64> = Array<Int64>(1)
    revealedSize[0] = 0
    let revealed: Array<Int64> = getRevealedMerkleNodes(missingLeaves, missingLeavesSize, revealedSize)
    //        assert(!contains(revealed, revealedSize[0], 0));
    // Deserialize input
    e input */        for (int i = 0; i < revealedSize[0]; i++)        {
            intLen -= this.dataSize;
            if (intLen < 0)
            {
                return -1;
            }
            Array::copyOf(input,  this.dataSize);
            this.haveNode[revealed[i]] = true;
        }
    if (intLen != 0) {
        return -1
    }
    return 0
    }

    public func generateSeeds(rootSeed: Array<Int8>, salt: Array<Int8>, repIndex: Int64) {
    this.nodes[0] = rootSeed
    this.haveNode[0] = true
    this.expandSeeds(salt, repIndex)
    }

    public func expandSeeds(salt: Array<Int8>, repIndex: Int64) {
    let tmp: Array<Int8> = Array<Int8>(2*MAX_SEED_SIZE_BYTES)
    // Walk the tree, expanding seeds where possible. Compute children of
         * non-leaf nodes.
    nodes. */        int lastNonLeaf = getParent(this.numNodes - 1)
    for (i in 0..= lastNonLeaf) {
        if (!this.haveNode[i]) {
            continue
        }
        hashSeed(tmp, this.nodes[i], salt, (byte) 1, repIndex, i)
        if (!this.haveNode[2 * i + 1])            {
                /* left child = H_left(seed_i || salt || t || i) */
                System.arraycopy(tmp, 0, this.nodes[2 * i + 1], 0, engine.seedSizeBytes) {
            ;
                this.haveNode[2 * i + 1] = true
        }
        // The last non-leaf node will only have a left child when there are an odd number of leaves
        r of leaves */            if (exists(2 * i + 2) && !this.haveNode[2 * i + 2])            {
                /* right child = H_right(seed_i || salt || t || i)  */
                Array::copyOf(tmp,  engine.seedSizeBytes );
                this.haveNode[2 * i + 2] = true;
            }
    }
    }

    public func hashSeed(digest_arr: Array<Int8>, inputSeed: Array<Int8>, salt: Array<Int8>, hashPrefix: Int8, repIndex: Int64, nodeIndex: Int64) {
    engine.digest.update(hashPrefix)
    engine.digest.update(inputSeed, 0, engine.seedSizeBytes)
    engine.digest.update(salt, 0, PicnicEngine.saltSizeBytes)
    engine.digest.update(Pack.shortToLittleEndian((short)(repIndex & 0xffff)), 0, 2)
    //todo check endianness
    engine.digest.update(Pack.shortToLittleEndian((short)(nodeIndex & 0xffff)), 0, 2)
    //todo check endianness
    engine.digest.doFinal(digest_arr, 0, 2 * engine.seedSizeBytes)
    //        System.out.println("hash: " + Hex.toHexString(digest_arr));
    }

    public func isLeftChild(node: Int64): Bool {
    //        assert(node != 0);
    return (node % 2 == 1)
    }

    public func hasRightChild(node: Int64): Bool {
    return (2 * node + 2 < this.numNodes && (exists(node)))
    }

    public func getParent(node: Int64): Int64 {
    //        assert(node != 0);
    if (isLeftChild(node))        {
            return (node - 1) {
        / 2
    }
    return (node - 2) / 2
    }

    public func exists(i: Int64): Bool {
    if (i >= this.numNodes) {
        return false
    }
    return this.exists[i]
    }

}