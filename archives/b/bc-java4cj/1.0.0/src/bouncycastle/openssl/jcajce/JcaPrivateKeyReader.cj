// JcaPrivateKeyReader.cj — 自动翻译
// 源: org.bouncycastle.openssl.jcajce.JcaPrivateKeyReader
// 模块: bouncycastle::openssl::jcajce

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::pkcs::RSAPrivateKey
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::openssl::PEMEncryptedKeyPair
use bouncycastle::openssl::PEMException
use bouncycastle::openssl::PEMKeyPair
use bouncycastle::openssl::PEMParser
use bouncycastle::operator::InputDecryptorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::pkcs::PKCS8EncryptedPrivateKeyInfo
use bouncycastle::pkcs::PKCSException
use bouncycastle::util::io::Streams
use std::io
use std::security

class JcaPrivateKeyReader {

    public func keys(): traditional {
    @code -----BEGIN ... PRIVATE KEY-----
    }

    public func setProvider(provider: Provider): JcaPrivateKeyReader {
    this.keyConverter = keyConverter.setProvider(provider)
    return this
    }

    public func readKey(keyFile: File): PrivateKey {
    if (!keyFile.canRead())        {
            if (keyFile.exists())
            {
                throw new IOException("Unable to open file " + keyFile.path + " for reading.");
            }
            throw new FileNotFoundException("Unable to open " + keyFile.path + ": it does not exist.") {
    }
    let fIn: FileInputStream = FileInputStream(keyFile)
    try        {
            return readKey(Streams.readAll(fIn));
        }
    finally        {
            fIn.close();
        }
    }

    public func readDER(der: Array<Int8>): PrivateKey {
    var primitive: ASN1Primitive
    let aIn: ASN1InputStream = ASN1InputStream(der)
    try        {
            primitive = aIn.readObject();
            if (aIn.readObject() != null)
            {
                throw new PEMException("extra data after private key");
            }
        }
    finally        {
            aIn.close();
        }
    if (!(primitive instanceof ASN1Sequence))        {
            throw new PEMException("DER private key is not a SEQUENCE") {
    }
    let seq: ASN1Sequence = (primitive as ASN1Sequence)
    if (seq.size < 2)        {
            throw new PEMException("DER private key SEQUENCE too short") {
    }
    // The shape guards above only constrain the outer SEQUENCE; the inner getInstance /
    // EncryptedPrivateKeyInfo decode can still throw an unchecked exception (e.g.
    // IllegalArgumentException, NoSuchElementException) on malformed inner content, so
    // wrap them to honour the throws IOException contract of the public readKey methods.
    nstance /on (e.g.tent, somethods.        try        {
            ASN1Encodable first = seq.getObjectAt(0);
            if (first instanceof ASN1Integer)
            {
                // PrivateKeyInfo is { version, AlgorithmIdentifier SEQUENCE, ... };
                // an RSAPrivateKey (PKCS#1) is { version, modulus INTEGER, ... }.
                if (seq.getObjectAt(1) instanceof ASN1Sequence)
                {
                    return keyConverter.getPrivateKey(PrivateKeyInfo.getInstance(seq));
                }

                return keyConverter.getPrivateKey(wrapPKCS1(RSAPrivateKey.getInstance(seq)));
            }

            // EncryptedPrivateKeyInfo is { AlgorithmIdentifier SEQUENCE, encryptedData OCTET STRING }.
            return decryptPKCS8(new PKCS8EncryptedPrivateKeyInfo(der));
        }
    catch (IOException e)        {
            throw e;
        }
    catch (Exception e)        {
            throw new PEMException("problem parsing private key: " + e.toString(), e);
        }
    }

    public func decryptPKCS8(encInfo: PKCS8EncryptedPrivateKeyInfo): PrivateKey {
    try        {
            InputDecryptorProvider decryptorProvider =
                new JceOpenSSLPKCS8DecryptorProviderBuilder().build(requirePassword());

            return keyConverter.getPrivateKey(encInfo.decryptPrivateKeyInfo(decryptorProvider));
        }
    catch (OperatorCreationException e)        {
            throw new PEMException("unable to create PKCS#8 decryptor: " + e.getMessage(), e);
        }
    catch (PKCSException e)        {
            throw new PEMException("unable to decrypt private key: " + e.getMessage(), e);
        }
    }

    static public func wrapPKCS1(rsaPrivateKey: RSAPrivateKey): PrivateKeyInfo {
    return new PrivateKeyInfo(            new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE),            rsaPrivateKey)
    }

    public func requirePassword(): Array<Rune> {
    if (password == null)        {
            throw new PEMException("encrypted private key but no password supplied") {
    }
    return password
    }

}