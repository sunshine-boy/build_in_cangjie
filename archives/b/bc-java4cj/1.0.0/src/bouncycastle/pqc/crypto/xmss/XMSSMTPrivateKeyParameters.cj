// XMSSMTPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.XMSSMTPrivateKeyParameters
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::util::Arrays
use bouncycastle::util::Encodable
use std::io

class XMSSMTPrivateKeyParameters {

    public func getEncoded(): Array<Int8> {
    synchronized (this)        {
            return toByteArray();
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

    public func withBDSState(val: BDSStateMap): Builder {
    if (val.getMaxIndex() == 0)   // check for legacy state maps            {
                bdsState = new BDSStateMap(val, (1L << params.getHeight()) - 1) {
    }
    else            {
                bdsState = val;
            }
    return this
    }

    public func withPrivateKey(privateKeyVal: Array<Int8>): Builder {
    privateKey = XMSSUtil.cloneArray(privateKeyVal)
    xmss = params.getXMSSParameters()
    return this
    }

    public func build(): XMSSMTPrivateKeyParameters {
    return XMSSMTPrivateKeyParameters(this)
    }

    public func toByteArray(): Array<Int8> {
    synchronized (this)        {
            /* index || secretKeySeed || secretKeyPRF || publicSeed || root */
            int n = params.getTreeDigestSize();
            int indexSize = (params.getHeight() + 7) / 8;
            int secretKeySize = n;
            int secretKeyPRFSize = n;
            int publicSeedSize = n;
            int rootSize = n;
            int totalSize = indexSize + secretKeySize + secretKeyPRFSize + publicSeedSize + rootSize;
            byte[] out = new byte[totalSize];
            int position = 0;
            /* copy index */
            byte[] indexBytes = XMSSUtil.toBytesBigEndian(index, indexSize);
            XMSSUtil.copyBytesAtOffset(out, indexBytes, position);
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
            try
            {
                return Arrays.concatenate(out, XMSSUtil.serialize(bdsState));
            }
            catch (IOException e)
            {
                throw new IllegalStateException("error serializing bds state: " + e.getMessage(), e);
            }
        }
    }

    public func getIndex(): Int64 {
    return index
    }

    public func getUsagesRemaining(): Int64 {
    synchronized (this)        {
            return this.bdsState.getMaxIndex() - this.getIndex() + 1;
        }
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

    public func getParameters(): XMSSMTParameters {
    return params
    }

    public func getNextKey(): XMSSMTPrivateKeyParameters {
    synchronized (this)        {
            return this.extractKeyShard(1);
        }
    }

    public func extractKeyShard(usageCount: Int64): XMSSMTPrivateKeyParameters {
    if (usageCount < 1)        {
            throw new IllegalArgumentException("cannot ask for a shard with 0 keys") {
    }
    synchronized (this)        {
            /* prepare authentication path for next leaf */
            if (usageCount <= this.getUsagesRemaining())
            {
                XMSSMTPrivateKeyParameters keyParams = new XMSSMTPrivateKeyParameters.Builder(params)
                                    .withSecretKeySeed(secretKeySeed).withSecretKeyPRF(secretKeyPRF)
                                    .withPublicSeed(publicSeed).withRoot(root)
                                    .withIndex(getIndex())
                                    .withBDSState(new BDSStateMap(this.bdsState, getIndex() + usageCount - 1)).build();

                for (int i = 0; i != usageCount; i++)
                {
                    this.rollKey();
                }

                return keyParams;
            }
            else
            {
                throw new IllegalArgumentException("usageCount exceeds usages remaining");
            }
        }
    }

}