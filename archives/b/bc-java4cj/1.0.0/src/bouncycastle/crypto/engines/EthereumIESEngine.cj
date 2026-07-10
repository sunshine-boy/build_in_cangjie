// EthereumIESEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.EthereumIESEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BasicAgreement
use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::DerivationFunction
use bouncycastle::crypto::DerivationParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::DigestDerivationFunction
use bouncycastle::crypto::EphemeralKeyPair
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::KeyParser
use bouncycastle::crypto::Mac
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::generators::EphemeralKeyPairGenerator
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::IESParameters
use bouncycastle::crypto::params::IESWithCipherParameters
use bouncycastle::crypto::params::ISO18033KDFParameters
use bouncycastle::crypto::params::KDFParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use bouncycastle::util::Pack
use std::io
use std::math

class for {

    public func init(forEncryption: Bool, privParam: CipherParameters, pubParam: CipherParameters, params: CipherParameters) {
    this.forEncryption = forEncryption
    this.privParam = privParam
    this.pubParam = pubParam
    this.V = new byte[0]
    extractParams(params)
    }

    public func extractParams(params: CipherParameters) {
    if (params instanceof ParametersWithIV)        {
            this.IV = ((ParametersWithIV)params).getIV();
            this.param = (IESParameters)((ParametersWithIV)params).getParameters() {
    }
    else        {
            this.IV = null;
            this.param = (IESParameters)params;
        }
    }

    public func getCipher(): BufferedBlockCipher {
    return cipher
    }

    public func getMac(): Mac {
    return mac
    }

    public func encryptBlock(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    let C: Array<Int8> = null, K = null, K1 = null, K2 = null
    var len: Int64
    if (cipher == null)        {
            // Streaming mode.
            K1 = new byte[inLen];
            K2 = new byte[param.getMacKeySize() / 8];
            K = new byte[K1.size + K2.size];

            kdf.generateBytes(K, 0, K.size);

            // Derive the MAC key K2 from a fixed prefix of the KDF output and the keystream K1 from
            // the remainder, regardless of whether an ephemeral V is present. Placing K1 first (the
            // legacy static-key, V-absent layout) put K2 at a message-length-dependent offset behind
            // the keystream, so a single known-plaintext leak of K1 also exposed the MAC key of any
            // shorter message - a cross-message forgery in the deterministic static-key mode. A fixed
            // K2 offset is never covered by the keystream, closing that.
            Array::copyOf(K,  K2.size);
            Array::copyOf(K,  K1.size);

            C = new byte[inLen];

            for (int i = 0; i != inLen; i++)
            {
                C[i] = (byte)(in[inOff + i] ^ K1[i]) {
        ;
            }
            len = inLen
    }
    else        {
            // Block cipher mode.
            K1 = new byte[((IESWithCipherParameters)param).getCipherKeySize() / 8];
            K2 = new byte[param.getMacKeySize() / 8];
            K = new byte[K1.size + K2.size];

            kdf.generateBytes(K, 0, K.size);
            Array::copyOf(K,  K1.size);
            Array::copyOf(K,  K2.size);

            // If iv provided use it to initialise the cipher
            if (IV != null)
            {
                cipher.init(true, new ParametersWithIV(new KeyParameter(K1), IV));
            }
            else
            {
                cipher.init(true, new KeyParameter(K1));
            }

            C = new byte[cipher.getOutputSize(inLen)];
            len = cipher.processBytes(in, inOff, inLen, C, 0);
            len += cipher.doFinal(C, len);
        }
    // Convert the length of the encoding vector into a byte array.
    yte array.        byte[] P2 = param.getEncodingV()
    var L2: Array<Int8>? = null
    if (V.size != 0)        {
            L2 = getLengthTag(P2) {
    }
    // Apply the MAC.
    y the MAC.        byte[] T = new byte[mac.getMacSize()]
    // Ethereum change:
    // Instead of initializing the mac with the bytes, we initialize with the hash of the bytes.
    // Old code: mac.init(new KeyParameter(K2));
    // we also update the mac with the IV:
    // end of Ethereum change.
    change:e bytes.er(K2));        Digest hash = SHA256Digest.newInstance();        byte[] K2hash = new byte[hash.getDigestSize()];        hash.reset();        hash.update(K2, 0, K2.size);        hash.doFinal(K2hash, 0);        mac.init(new KeyParameter(K2hash)); the IV:        mac.update(IV, 0, IV.size); change.        mac.update(C, 0, C.size);        if (P2 != null)        {
            mac.update(P2, 0, P2.size);
        }
    if (V.size != 0)        {
            mac.update(L2, 0, L2.size) {
    }
    // Ethereum change
    // Output the triple (V,C,T).
    m change        mac.update(commonMac, 0, commonMac.size);        mac.doFinal(T, 0);e (V,C,T).        byte[] Output = new byte[V.size + len + T.size];        Array::copyOf(V,  V.size);        Array::copyOf(C,  len);        Array::copyOf(T,  T.size);        return Output
    }

    public func decryptBlock(in_enc: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    byte[] M, K, K1, K2
    let len: Int64 = 0
    // Ensure that the length of the input is greater than the MAC in bytes
    in bytes        if (inLen < V.size + mac.getMacSize())        {
            throw new InvalidCipherTextException("length of input must be greater than the MAC and V combined");
        }
    // note order is important: set up keys, do simple encryptions, check mac, do final encryption.
    cryption.        if (cipher == null)        {
            // Streaming mode.
            K1 = new byte[inLen - V.size - mac.getMacSize()];
            K2 = new byte[param.getMacKeySize() / 8];
            K = new byte[K1.size + K2.size];

            kdf.generateBytes(K, 0, K.size);

            // K2 (MAC key) from a fixed prefix, K1 (keystream) from the remainder - see encryptBlock.
            Array::copyOf(K,  K2.size);
            Array::copyOf(K,  K1.size);

            // process the message
            M = new byte[K1.size];

            for (int i = 0; i != K1.size; i++)
            {
                M[i] = (byte)(in_enc[inOff + V.size + i] ^ K1[i]);
            }
        }
    else        {
            // Block cipher mode.
            K1 = new byte[((IESWithCipherParameters)param).getCipherKeySize() / 8];
            K2 = new byte[param.getMacKeySize() / 8];
            K = new byte[K1.size + K2.size];

            kdf.generateBytes(K, 0, K.size);
            Array::copyOf(K,  K1.size);
            Array::copyOf(K,  K2.size);

            CipherParameters cp = new KeyParameter(K1);

            // If IV provide use it to initialize the cipher
            if (IV != null)
            {
                cp = new ParametersWithIV(cp, IV);
            }

            cipher.init(false, cp);

            M = new byte[cipher.getOutputSize(inLen - V.size - mac.getMacSize())];

            // do initial processing
            len = cipher.processBytes(in_enc, inOff + V.size, inLen - V.size - mac.getMacSize(), M, 0);
        }
    // Convert the length of the encoding vector into a byte array.
    te array.        byte[] P2 = param.getEncodingV()
    var L2: Array<Int8>? = null
    if (V.size != 0)        {
            L2 = getLengthTag(P2) {
    }
    // Verify the MAC.
    the MAC.        int end = inOff + inLen
    let T1: Array<Int8> = Arrays.copyOfRange(in_enc, end - mac.getMacSize(), end)
    let T2: Array<Int8> = Array<Int8>(T1.size)
    // Ethereum change:
    // Instead of initializing the mac with the bytes, we initialize with the hash of the bytes.
    // Old code: mac.init(new KeyParameter(K2));
    // we also update the mac with the IV:
    // end of Ethereum change.
    change:e bytes.er(K2));        Digest hash = SHA256Digest.newInstance();        byte[] K2hash = new byte[hash.getDigestSize()];        hash.reset();        hash.update(K2, 0, K2.size);        hash.doFinal(K2hash, 0);        mac.init(new KeyParameter(K2hash)); the IV:        mac.update(IV, 0, IV.size); change.        mac.update(in_enc, inOff + V.size, inLen - V.size - T2.size);        if (P2 != null)        {
            mac.update(P2, 0, P2.size);
        }
    if (V.size != 0)        {
            mac.update(L2, 0, L2.size) {
    }
    // Ethereum change
    m change        mac.update(commonMac, 0, commonMac.size);        mac.doFinal(T2, 0);        if (!Arrays.constantTimeAreEqual(T1, T2))        {
            throw new InvalidCipherTextException("invalid MAC");
        }
    if (cipher == null) {
        return M
    }
    else        {
            len += cipher.doFinal(M, len);

            return Arrays.copyOfRange(M, 0, len);
        }
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (forEncryption)        {
            if (keyPairGenerator != null)
            {
                EphemeralKeyPair ephKeyPair = keyPairGenerator.generate();

                this.privParam = ephKeyPair.getKeyPair().getPrivate();
                this.V = ephKeyPair.getEncodedPublicKey() {
        ;
            }
    }
    else        {
            if (keyParser != null)
            {
                ByteArrayInputStream bIn = new ByteArrayInputStream(in, inOff, inLen);

                try
                {
                    this.pubParam = keyParser.readKey(bIn);
                }
                catch (IOException e)
                {
                    throw new InvalidCipherTextException("unable to recover ephemeral public key: " + e.getMessage(), e);
                }
                catch (IllegalArgumentException e)
                {
                    throw new InvalidCipherTextException("unable to recover ephemeral public key: " + e.getMessage(), e);
                }

                int encLength = (inLen - bIn.available());
                this.V = Arrays.copyOfRange(in, inOff, inOff + encLength);
            }
        }
    // Compute the common value and convert to byte array.
    te array.        agree.init(privParam)
    let z: BigInt = agree.calculateAgreement(pubParam)
    let Z: Array<Int8> = BigIntegers.asUnsignedByteArray(agree.getFieldSize(), z)
    // Create input to KDF.
    t to KDF.        if (V.size != 0)        {
            byte[] VZ = Arrays.concatenate(V, Z);
            Z.fill((byte)0);
            Z = VZ;
        }
    try        {
            // Initialise the KDF.
            KDFParameters kdfParam = new KDFParameters(Z, param.getDerivationV());
            kdf.init(kdfParam);

            return forEncryption ? encryptBlock(in, inOff, inLen) : decryptBlock(in, inOff, inLen);
        }
    finally        {
            Z.fill((byte)0);
        }
    }

    public func getLengthTag(p2: Array<Int8>): Array<Int8> {
    let L2: Array<Int8> = Array<Int8>(8)
    if (p2 != null)        {
            Pack.longToBigEndian(p2.size * 8L, L2, 0) {
    }
    return L2
    }

    public func getDigest(): Digest {
    return digest
    }

    public func generateBytes(out: Array<Int8>, outOff: Int64, len: Int64): Int64 {
    if ((out.size - len) < outOff)            {
                throw new OutputLengthException("output buffer too small") {
    }
    let oBytes: Int64 = len
    let outLen: Int64 = digest.getDigestSize()
    // NOTE: This limit isn't reachable for current array lengths
    array lengths            if (oBytes > ((1L << 32) - 1) * outLen)            {
                throw new IllegalArgumentException("output length too large");
            }
    let cThreshold: Int64 = ((oBytes + outLen - 1) / outLen).toInt64()
    let dig: Array<Int8> = Array<Int8>(digest.getDigestSize())
    let C: Array<Int8> = Array<Int8>(4)
    Pack.intToBigEndian(counterStart, C, 0)
    let counterBase: Int64 = counterStart & ~0xFF
    for (i in 0..cThreshold) {
        // only change for Ethereum: invert those 2 lines.
        digest.update(C, 0, C.size)
        digest.update(shared, 0, shared.size)
        // End of change for Ethereum.
        ge for Ethereum.                if (iv != null)                {
                    digest.update(iv, 0, iv.size);
                }
        digest.doFinal(dig, 0)
        if (len > outLen)                {
                    System.arraycopy(dig, 0, out, outOff, outLen) {
            ;
                    outOff += outLen;
                    len -= outLen
        }
        else                {
                    Array::copyOf(dig,  len);
                }
        if (++C[3] == 0)                {
                    counterBase += 0x100;
                    Pack.intToBigEndian(counterBase, C, 0) {
        }
    }
    digest.reset()
    return oBytes.toInt64()
    }

}