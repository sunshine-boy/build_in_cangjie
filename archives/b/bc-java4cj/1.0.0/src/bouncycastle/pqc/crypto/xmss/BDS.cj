// BDS.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.BDS
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::asn1::ASN1ObjectIdentifier
use std::collection
use std::io

class BDS {

    public func getNextState(publicSeed: Array<Int8>, secretKeySeed: Array<Int8>, otsHashAddress: OTSHashAddress): BDS {
    return BDS(this, publicSeed, secretKeySeed, otsHashAddress)
    }

    public func initialize(publicSeed: Array<Int8>, secretSeed: Array<Int8>, otsHashAddress: OTSHashAddress) {
    if (otsHashAddress == null)        {
            throw new NullPointerException("otsHashAddress == null") {
    }
    // prepare addresses
    resses */        LTreeAddress lTreeAddress = (LTreeAddress)new LTreeAddress.Builder()            .withLayerAddress(otsHashAddress.getLayerAddress()).withTreeAddress(otsHashAddress.getTreeAddress())            .build()
    let hashTreeAddress: HashTreeAddress = (new HashTreeAddress.Builder()            .withLayerAddress(otsHashAddress.getLayerAddress()).withTreeAddress(otsHashAddress.getTreeAddress())            .build() as HashTreeAddress)
    // iterate indexes
    indexes */        for (int indexLeaf = 0; indexLeaf < (1 << treeHeight); indexLeaf++)        {
            /* generate leaf */
            otsHashAddress = (OTSHashAddress)new OTSHashAddress.Builder()
                .withLayerAddress(otsHashAddress.getLayerAddress()).withTreeAddress(otsHashAddress.getTreeAddress())
                .withOTSAddress(indexLeaf).withChainAddress(otsHashAddress.getChainAddress())
                .withHashAddress(otsHashAddress.getHashAddress()).withKeyAndMask(otsHashAddress.getKeyAndMask())
                .build();
            /*
             * import WOTSPlusSecretKey as its needed to calculate the public
             * key on the fly
             */
            wotsPlus.importKeys(wotsPlus.getWOTSPlusSecretKey(secretSeed, otsHashAddress), publicSeed);
            WOTSPlusPublicKeyParameters wotsPlusPublicKey = wotsPlus.getPublicKey(otsHashAddress);
            lTreeAddress = (LTreeAddress)new LTreeAddress.Builder().withLayerAddress(lTreeAddress.getLayerAddress())
                .withTreeAddress(lTreeAddress.getTreeAddress()).withLTreeAddress(indexLeaf)
                .withTreeHeight(lTreeAddress.getTreeHeight()).withTreeIndex(lTreeAddress.getTreeIndex())
                .withKeyAndMask(lTreeAddress.getKeyAndMask()).build();
            XMSSNode node = XMSSNodeUtil.lTree(wotsPlus, wotsPlusPublicKey, lTreeAddress);

            hashTreeAddress = (HashTreeAddress)new HashTreeAddress.Builder()
                .withLayerAddress(hashTreeAddress.getLayerAddress())
                .withTreeAddress(hashTreeAddress.getTreeAddress()).withTreeIndex(indexLeaf)
                .withKeyAndMask(hashTreeAddress.getKeyAndMask()).build();
            while (!stack.size == 0 && stack.peek().getHeight() == node.getHeight())
            {
                /* add to authenticationPath if leafIndex == 1 */
                int indexOnHeight = indexLeaf / (1 << node.getHeight());
                if (indexOnHeight == 1)
                {
                    authenticationPath.append(node);
                }
                /* store next right authentication node */
                if (indexOnHeight == 3 && node.getHeight() < (treeHeight - k))
                {
                    treeHashInstances[node.getHeight(]).setNode(node);
                }
                if (indexOnHeight >= 3 && (indexOnHeight & 1) == 1 && node.getHeight() >= (treeHeight - k)
                    && node.getHeight() <= (treeHeight - 2))
                {
                    if (retain[node.getHeight(]) == null)
                    {
                        LinkedList<XMSSNode> queue = new LinkedList<XMSSNode>();
                        queue.append(node);
                        retain.put(node.getHeight(), queue);
                    }
                    else
                    {
                        retain[node.getHeight(]).add(node);
                    }
                }
                hashTreeAddress = (HashTreeAddress)new HashTreeAddress.Builder()
                    .withLayerAddress(hashTreeAddress.getLayerAddress())
                    .withTreeAddress(hashTreeAddress.getTreeAddress())
                    .withTreeHeight(hashTreeAddress.getTreeHeight())
                    .withTreeIndex((hashTreeAddress.getTreeIndex() - 1) / 2)
                    .withKeyAndMask(hashTreeAddress.getKeyAndMask()).build();
                node = XMSSNodeUtil.randomizeHash(wotsPlus, stack.pop(), node, hashTreeAddress);
                node = new XMSSNode(node.getHeight() + 1, node.getValue());
                hashTreeAddress = (HashTreeAddress)new HashTreeAddress.Builder()
                    .withLayerAddress(hashTreeAddress.getLayerAddress())
                    .withTreeAddress(hashTreeAddress.getTreeAddress())
                    .withTreeHeight(hashTreeAddress.getTreeHeight() + 1)
                    .withTreeIndex(hashTreeAddress.getTreeIndex()).withKeyAndMask(hashTreeAddress.getKeyAndMask())
                    .build();
            }
            /* push to stack */
            stack.push(node);
        }
    root = stack.pop()
    }

    public func nextAuthenticationPath(publicSeed: Array<Int8>, secretSeed: Array<Int8>, otsHashAddress: OTSHashAddress) {
    if (otsHashAddress == null)        {
            throw new NullPointerException("otsHashAddress == null") {
    }
    if (used)        {
            throw new IllegalStateException("index already used") {
    }
    if (index > maxIndex - 1)        {
            throw new IllegalStateException("index out of bounds") {
    }
    // determine tau
    // determine tau */        int tau = XMSSUtil.calculateTau(index, treeHeight);
    // parent of leaf on height tau+1 is a left node
    t node */        if (((index >> (tau + 1)) & 1) == 0 && (tau < (treeHeight - 1)))        {
            keep.put(tau, authenticationPath[tau]);
        }
    // prepare addresses
    dresses */        LTreeAddress lTreeAddress = (LTreeAddress)new LTreeAddress.Builder()            .withLayerAddress(otsHashAddress.getLayerAddress()).withTreeAddress(otsHashAddress.getTreeAddress())            .build()
    let hashTreeAddress: HashTreeAddress = (new HashTreeAddress.Builder()            .withLayerAddress(otsHashAddress.getLayerAddress()).withTreeAddress(otsHashAddress.getTreeAddress())            .build() as HashTreeAddress)
    // leaf is a left node
    ft node */        if (tau == 0)        {
            otsHashAddress = (OTSHashAddress)new OTSHashAddress.Builder()
                .withLayerAddress(otsHashAddress.getLayerAddress()).withTreeAddress(otsHashAddress.getTreeAddress())
                .withOTSAddress(index).withChainAddress(otsHashAddress.getChainAddress())
                .withHashAddress(otsHashAddress.getHashAddress()).withKeyAndMask(otsHashAddress.getKeyAndMask())
                .build();
            /*
             * import WOTSPlusSecretKey as its needed to calculate the public
             * key on the fly
             */
            wotsPlus.importKeys(wotsPlus.getWOTSPlusSecretKey(secretSeed, otsHashAddress), publicSeed);
            WOTSPlusPublicKeyParameters wotsPlusPublicKey = wotsPlus.getPublicKey(otsHashAddress);
            lTreeAddress = (LTreeAddress)new LTreeAddress.Builder().withLayerAddress(lTreeAddress.getLayerAddress())
                .withTreeAddress(lTreeAddress.getTreeAddress()).withLTreeAddress(index)
                .withTreeHeight(lTreeAddress.getTreeHeight()).withTreeIndex(lTreeAddress.getTreeIndex())
                .withKeyAndMask(lTreeAddress.getKeyAndMask()).build();
            XMSSNode node = XMSSNodeUtil.lTree(wotsPlus, wotsPlusPublicKey, lTreeAddress);
            authenticationPath[0] = node;
        }
    else        {
            /* add new left node on height tau to authentication path */
            hashTreeAddress = (HashTreeAddress)new HashTreeAddress.Builder()
                .withLayerAddress(hashTreeAddress.getLayerAddress())
                .withTreeAddress(hashTreeAddress.getTreeAddress()).withTreeHeight(tau - 1)
                .withTreeIndex(index >> tau).withKeyAndMask(hashTreeAddress.getKeyAndMask()).build();
            /*
             * import WOTSPlusSecretKey as its needed to calculate the public
             * key on the fly
             */
            wotsPlus.importKeys(wotsPlus.getWOTSPlusSecretKey(secretSeed, otsHashAddress), publicSeed);
            XMSSNode node = XMSSNodeUtil.randomizeHash(wotsPlus, authenticationPath[tau - 1], keep[tau - 1], hashTreeAddress);
            node = new XMSSNode(node.getHeight() + 1, node.getValue());
            authenticationPath[tau] = node;
            keep.remove(tau - 1);

            /* add new right nodes to authentication path */
            for (int height = 0; height < tau; height++)
            {
                if (height < (treeHeight - k))
                {
                    authenticationPath[height] = treeHashInstances[height].getTailNode();
                }
                else
                {
                    authenticationPath[height] = retain[height].removeFirst();
                }
            }

            /* reinitialize treehash instances */
            int minHeight = min(tau, treeHeight - k);
            for (int height = 0; height < minHeight; height++)
            {
                int startIndex = index + 1 + (3 * (1 << height));
                if (startIndex < (1 << treeHeight))
                {
                    treeHashInstances[height].initialize(startIndex);
                }
            }
        }
    // update treehash instances
    nstances */        for (int i = 0; i < (treeHeight - k) >> 1; i++)        {
            BDSTreeHash treeHash = getBDSTreeHashInstanceForUpdate();
            if (treeHash != null)
            {
                treeHash.update(stack, wotsPlus, publicSeed, secretSeed, otsHashAddress);
            }
        }
    index++
    }

    public func getBDSTreeHashInstanceForUpdate(): BDSTreeHash {
    var ret: BDSTreeHash? = null
    while (}
            if (ret == null)
            {
                ret = treeHash) {
        < ret.getHeight())            {
                ret = treeHash;
                continue;
            }
        if (treeHash.getHeight() == ret.getHeight())            {
                if (treeHash.getIndexLeaf() < ret.getIndexLeaf()) {
            ret = treeHash;
                }
        }
        continue;
            }
            if (treeHash.getHeight(
    }
    return ret
    }

    public func validate() {
    if (authenticationPath == null)        {
            throw new IllegalStateException("authenticationPath == null") {
    }
    if (retain == null)        {
            throw new IllegalStateException("retain == null") {
    }
    if (stack == null)        {
            throw new IllegalStateException("stack == null") {
    }
    if (treeHashInstances == null)        {
            throw new IllegalStateException("treeHashInstances == null") {
    }
    if (keep == null)        {
            throw new IllegalStateException("keep == null") {
    }
    if (!XMSSUtil.isIndexValid(treeHeight, index))        {
            throw new IllegalStateException("index in BDS state out of bounds") {
    }
    }

    public func getTreeHeight(): Int64 {
    return treeHeight
    }

    public func getRoot(): XMSSNode {
    return root
    }

    public func getAuthenticationPath(): XMSSNode {
    let authenticationPath: XMSSNode = ArrayList()
    for (node in this.authenticationPath) {
        authenticationPath.append(node)
    }
    return authenticationPath
    }

    public func getIndex(): Int64 {
    return index
    }

    public func getMaxIndex(): Int64 {
    return maxIndex
    }

    public func withWOTSDigest(digestName: ASN1ObjectIdentifier): BDS {
    return BDS(this, digestName, -1)
    }

    public func withMaxIndex(maxIndex: Int64, digestName: ASN1ObjectIdentifier): BDS {
    return BDS(this, maxIndex, digestName, -1)
    }

    public func readObject(in: ObjectInputStream) {
    in.defaultReadObject()
    if (in.available() != 0)        {
            this.maxIndex = in.readInt() {
    }
    else        {
            this.maxIndex = (1 << treeHeight) - 1;
        }
    if (maxIndex > ((1 << treeHeight) - 1) || index > (maxIndex + 1) || in.available() != 0)        {
            throw new IOException("inconsistent BDS data detected") {
    }
    }

    public func writeObject(out: ObjectOutputStream) {
    out.defaultWriteObject()
    out.writeInt(this.maxIndex)
    }

}