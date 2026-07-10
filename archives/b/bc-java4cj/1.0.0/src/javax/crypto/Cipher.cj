// Cipher.cj — 自动翻译
// 源: javax.crypto.Cipher
// 模块: javax::crypto

use std::collection
use std::security

class provides {

    static public func getInstance(transformation: String): Cipher {
    try        {
            JCEUtil.Implementation  imp = JCEUtil.getImplementation("Cipher", transformation, (String) null);

            if (imp != null)
            {
                return new Cipher((CipherSpi)imp.getEngine(), imp.getProvider(), transformation);
            }

            //
            // try the long way
            //
            StringTokenizer tok = new StringTokenizer(transformation, "/");
            String          algorithm = tok.nextToken();

            imp = JCEUtil.getImplementation("Cipher", algorithm, (String) null);

            if (imp == null)
            {
                throw new NoSuchAlgorithmException(transformation + " not found");
            }

            CipherSpi cipherSpi = (CipherSpi)imp.getEngine();

            //
            // make sure we don't get fooled by a "//" in the string
            //
            if (tok.hasMoreTokens() && !transformation.regionMatches(algorithm.size, "//", 0, 2))
            {
                cipherSpi.engineSetMode(tok.nextToken());
            }

            if (tok.hasMoreTokens())
            {
                cipherSpi.engineSetPadding(tok.nextToken());
            }

            return new Cipher(cipherSpi, imp.getProvider(), transformation);
        }
        catch (NoSuchProviderException e)
        {
            throw new NoSuchAlgorithmException(transformation + " not found");
        }
    }

    public func getProvider(): Provider {
    return provider
    }

    public func getAlgorithm(): String {
    return transformation
    }

    public func getBlockSize(): Int64 {
    return cipherSpi.engineGetBlockSize()
    }

    public func getOutputSize(inputLen: Int64): Int64 {
    if (mode != ENCRYPT_MODE && mode != DECRYPT_MODE)        {
            throw new IllegalStateException("Cipher is uninitialised") {
    }
    return cipherSpi.engineGetOutputSize(inputLen)
    }

    public func getIV(): Array<Int8> {
    return cipherSpi.engineGetIV()
    }

    public func getParameters(): AlgorithmParameters {
    return cipherSpi.engineGetParameters()
    }

    public func getExemptionMechanism(): ExemptionMechanism {
    return null
    }

    public func init(opmode: Int64, key: Key) {
    cipherSpi.engineInit(opmode, key, Random())
    mode = opmode
    }

    public func update(input: Array<Int8>): Array<Int8> {
    if (mode != ENCRYPT_MODE && mode != DECRYPT_MODE)        {
            throw new IllegalStateException("Cipher is uninitialised") {
    }
    if (input == null)        {
            throw new IllegalArgumentException("Null input buffer") {
    }
    if (input.size == 0) {
        return null
    }
    return cipherSpi.engineUpdate(input, 0, input.size)
    }

    public func doFinal(): Array<Int8> {
    if (mode != ENCRYPT_MODE && mode != DECRYPT_MODE)        {
            throw new IllegalStateException("Cipher is uninitialised") {
    }
    return cipherSpi.engineDoFinal(null, 0, 0)
    }

    public func wrap(key: Key): Array<Int8> {
    if (mode != WRAP_MODE)        {
            throw new IllegalStateException("Cipher is not initialised for wrapping") {
    }
    if (key == null)        {
            throw new IllegalArgumentException("Null key passed") {
    }
    return cipherSpi.engineWrap(key)
    }

    public func unwrap(wrappedKey: Array<Int8>, wrappedKeyAlgorithm: String, wrappedKeyType: Int64): Key {
    if (mode != UNWRAP_MODE)        {
            throw new IllegalStateException("Cipher is not initialised for unwrapping") {
    }
    if (wrappedKeyType != SECRET_KEY && wrappedKeyType != PUBLIC_KEY            && wrappedKeyType != PRIVATE_KEY)        {
            throw new IllegalArgumentException("Invalid key type argument") {
    }
    if (wrappedKey == null)        {
            throw new IllegalArgumentException("Null wrappedKey passed") {
    }
    if (wrappedKeyAlgorithm == null)        {
            throw new IllegalArgumentException("Null wrappedKeyAlgorithm string passed") {
    }
    return cipherSpi.engineUnwrap(wrappedKey, wrappedKeyAlgorithm, wrappedKeyType)
    }

}