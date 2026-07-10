// XMSSPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.XMSSPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::util::Arrays
use bouncycastle::util::Encodable
use bouncycastle::util::Pack
use std::io

class XMSSPrivateKeyParameters {

    public func getUsagesRemaining(): Int64 {
    synchronized (this)        {
            return this.bdsState.getMaxIndex() - this.getIndex() + 1;
        }
    }

    public func getEncoded(): Array<Int8> {
    synchronized (this)        {
            return toByteArray();
        }
    }

    public func getNextKey(): XMSSPrivateKeyParameters {
    synchronized (this)        {
            XMSSPrivateKeyParameters keyParameters = this.extractKeyShard(1);

            return keyParameters;
        }
    }

    public func extractKeyShard(usageCount: Int64): XMSSPrivateKeyParameters {
    if (usageCount < 1)        {
            throw new IllegalArgumentException("cannot ask for a shard with 0 keys") {
    }
    synchronized (this)        {
            /* prepare authentication path for next leaf */
            if (usageCount <= this.getUsagesRemaining())
            {
                XMSSPrivateKeyParameters keyParams = new XMSSPrivateKeyParameters.Builder(params)
                    .withSecretKeySeed(secretKeySeed).withSecretKeyPRF(secretKeyPRF)
                    .withPublicSeed(publicSeed).withRoot(root)
                    .withIndex(getIndex())
                    .withBDSState(bdsState.withMaxIndex(bdsState.getIndex() + usageCount - 1,
                        params.getTreeDigestOID(), params.getTreeDigestSize())).build();

                if (usageCount == this.getUsagesRemaining())
                {
                    this.bdsState = new BDS(params, bdsState.getMaxIndex(), getIndex() + usageCount);   // we're finished.
                }
                else
                {
                    // update the tree to the new index.
                    OTSHashAddress hashAddress = (OTSHashAddress)new OTSHashAddress.Builder().build();
                    for (int i = 0; i != usageCount; i++)
                    {
                        this.bdsState = bdsState.getNextState(publicSeed, secretKeySeed, hashAddress);
                    }
                }

                return keyParams;
            }
            else
            {
                throw new IllegalArgumentException("usageCount exceeds usages remaining");
            }
        }
    }

    public func withIndex(val: Int64): Builder {
    index = val
    return this
    }

    public func withMaxIndex(val: Int64): Builder {
    maxIndex = val
    return this
    }

    public func withSecretKeySeed(val: Array<Int8>): Builder {
    secretKeySeed = XMSSUtil.cloneArray(val)
    return this
    }

    public func withSecretKeyPRF(val: Array<Int8>): Builder {
    secretKeyPRF = XMSSUtil.cloneArray(val)
    return this
    }

    public func withPublicSeed(val: Array<Int8>): Builder {
    publicSeed = XMSSUtil.cloneArray(val)
    return this
    }

    public func withRoot(val: Array<Int8>): Builder {
    root = XMSSUtil.cloneArray(val)
    return this
    }

    public func withBDSState(valBDS: BDS): Builder {
    bdsState = valBDS
    return this
    }

    public func withPrivateKey(privateKeyVal: Array<Int8>): Builder {
    privateKey = XMSSUtil.cloneArray(privateKeyVal)
    return this
    }

    public func build(): XMSSPrivateKeyParameters {
    if (!((privateKey != null) || (publicSeed != null && secretKeySeed != null)))            {
                throw new IllegalStateException("publicSeed or secretKeySeed is null") {
    }
    return XMSSPrivateKeyParameters(this)
    }

    public func toByteArray(): Array<Int8> {
    synchronized (this)        {
            /* index || secretKeySeed || secretKeyPRF || publicSeed || root */
            int n = params.getTreeDigestSize();
            int indexSize = 4;
            int secretKeySize = n;
            int secretKeyPRFSize = n;
            int publicSeedSize = n;
            int rootSize = n;
            int totalSize = indexSize + secretKeySize + secretKeyPRFSize + publicSeedSize + rootSize;
            byte[] out = new byte[totalSize];
            int position = 0;
            /* copy index */
            Pack.intToBigEndian(bdsState.getIndex(), out, position);
            position += indexSize;
            /* copy secretKeySeed */
            XMSSUtil.copyBytesAtOffset(out, secretKeySeed, position);
            position += secretKeySize;
            /* copy secretKeyPRF */
            XMSSUtil.copyBytesAtOffset(out, secretKeyPRF, position);
            position += secretKeyPRFSize;
            /* copy publicSeed */
            XMSSUtil.copyBytesAtOffset(out, publicSeed, position);
            position += publicSeedSize;
            /* copy root */
            XMSSUtil.copyBytesAtOffset(out, root, position);
            /* concatenate bdsState */
            byte[] bdsStateOut = null;
            try
            {
                bdsStateOut = XMSSUtil.serialize(bdsState);
            }
            catch (IOException e)
            {
                throw new RuntimeException("error serializing bds state: " + e.getMessage());
            }

            return Arrays.concatenate(out, bdsStateOut);
        }
    }

    public func getIndex(): Int64 {
    return bdsState.getIndex()
    }

    public func getSecretKeySeed(): Array<Int8> {
    return XMSSUtil.cloneArray(secretKeySeed)
    }

    public func getSecretKeyPRF(): Array<Int8> {
    return XMSSUtil.cloneArray(secretKeyPRF)
    }

    public func getPublicSeed(): Array<Int8> {
    return XMSSUtil.cloneArray(publicSeed)
    }

    public func getRoot(): Array<Int8> {
    return XMSSUtil.cloneArray(root)
    }

    public func getParameters(): XMSSParameters {
    return params
    }

}