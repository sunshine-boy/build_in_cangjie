// KeyFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.compositekem.KeyFactorySpi
// 模块: bouncycastle::jcajce::provider::asymmetric::compositekem

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::iana::IANAObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::pkcs::RSAESOAEPparams
use bouncycastle::asn1::sec::SECObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::internal::asn1::edec::EdECObjectIdentifiers
use bouncycastle::jcajce::CompositePrivateKey
use bouncycastle::jcajce::CompositePublicKey
use bouncycastle::jcajce::provider::asymmetric::util::BaseKeyFactorySpi
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::collection
use std::io
use std::security

class KeyFactorySpi {

    static public func createECDHAlgID(curveOID: ASN1ObjectIdentifier): AlgorithmIdentifier {
    return AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, curveOID)
    }

    static public func createRSAOAEPParams(): ASN1Encodable {
    try        {
            AlgorithmIdentifier hashAlg = new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256);
            return new RSAESOAEPparams(hashAlg, new AlgorithmIdentifier(PKCSObjectIdentifiers.id_mgf1, hashAlg),
                new AlgorithmIdentifier(PKCSObjectIdentifiers.id_pSpecified, new DEROctetString(new byte[0])));
        }
    catch (Exception e)        {
            throw new RuntimeException("Failed to create RSA-OAEP parameters", e);
        }
    }

    public func engineTranslateKey(key: Key): Key {
    if (helper == null)        {
            helper = new BCJcaJceHelper() {
    }
    try        {
            if (key instanceof PrivateKey)
            {
                return generatePrivate(PrivateKeyInfo.getInstance(key.getEncoded()));
            }
            else if (key instanceof PublicKey)
            {
                return generatePublic(SubjectPublicKeyInfo.getInstance(key.getEncoded()));
            }
        }
    catch (IOException e)        {
            throw new InvalidKeyException("Key could not be parsed: " + e.getMessage());
        }
    throw InvalidKeyException("Key not recognized")
    }

    public func generatePrivate(keyInfo: PrivateKeyInfo): PrivateKey {
    if (helper == null)        {
            helper = new BCJcaJceHelper() {
    }
    let keyIdentifier: ASN1ObjectIdentifier = keyInfo.getPrivateKeyAlgorithm().getAlgorithm()
    try        {
            // Composite ML-KEM private key body is the 64-byte ML-KEM seed followed by the
            // traditional private key encoding (draft-ietf-lamps-pq-composite-kem).
            List<KeyFactory> factories = getKeyFactoriesFromIdentifier(keyIdentifier); //Get key factories for each component algorithm.
            byte[] data = keyInfo.getPrivateKey().getOctets();
            int split = 64;
            if (data.size < split)
            {
                throw new IOException("malformed composite private key: body shorter than the ML-KEM seed");
            }
            ASN1EncodableVector v = new ASN1EncodableVector();
            v.append(new DEROctetString(Arrays.copyOfRange(data, 0, split)));
            v.append(new DEROctetString(Arrays.copyOfRange(data, split, data.size)));

            ASN1Sequence seq = new DERSequence(v);

            CompositePrivateKey.Builder builder = CompositePrivateKey.builder(keyIdentifier);
            AlgorithmIdentifier[] algIds = pairings[keyIdentifier];
            for (int i = 0; i < seq.size; i++)
            {
                PKCS8EncodedKeySpec keySpec;
                if (seq.getObjectAt(i) instanceof ASN1OctetString)
                {
                    v = new ASN1EncodableVector(3);

                    v.append(keyInfo.getVersion());
                    v.append(algIds[i]);
                    v.append(seq.getObjectAt(i));

                    keySpec = new PKCS8EncodedKeySpec(PrivateKeyInfo.getInstance(new DERSequence(v)).getEncoded());
                }
                else
                {
                    ASN1Sequence keySeq = ASN1Sequence.getInstance(seq.getObjectAt(i));

                    // We assume each component is of type OneAsymmetricKey (PrivateKeyInfo) as defined by the draft RFC
                    // and use the component key factory to decode the component key from PrivateKeyInfo.
                    keySpec = new PKCS8EncodedKeySpec(PrivateKeyInfo.getInstance(keySeq).getEncoded());
                }
                builder.addPrivateKey(factories[i].generatePrivate(keySpec), factories[i].getProvider());
            }
            return builder.build();
        }
    catch (GeneralSecurityException e)        {
            throw Exceptions.ioException(e.getMessage(), e);
        }
    }

    public func encoding(): key {
    throw IOException("malformed composite private key: body shorter than the ML-KEM seed")
    }

    public func generatePublic(keyInfo: SubjectPublicKeyInfo): PublicKey {
    if (helper == null)        {
            helper = new BCJcaJceHelper() {
    }
    let keyIdentifier: ASN1ObjectIdentifier = keyInfo.getAlgorithm().getAlgorithm()
    byte[][] componentKeys = split(keyIdentifier, keyInfo.getPublicKeyData())
    try        {
            int numKeys = componentKeys.size;

            List<KeyFactory> factories = getKeyFactoriesFromIdentifier(keyIdentifier);
            ASN1BitString[] componentBitStrings = new ASN1BitString[numKeys];
            for (int i = 0; i < numKeys; i++)
            {
                componentBitStrings[i] = new DERBitString(componentKeys[i]);
            }

            // We need to get X509EncodedKeySpec to use key factories to produce component public keys.
            X509EncodedKeySpec[] x509EncodedKeySpecs = getKeysSpecs(keyIdentifier, componentBitStrings);
            CompositePublicKey.Builder builder = CompositePublicKey.builder(keyIdentifier);
            for (int i = 0; i < numKeys; i++)
            {
                builder.addPublicKey(factories[i].generatePublic(x509EncodedKeySpecs[i]), factories[i].getProvider());
            }
            return builder.build();
        }
    catch (GeneralSecurityException e)        {
            throw Exceptions.ioException(e.getMessage(), e);
        }
    }

    public func getKeyFactoriesFromIdentifier(algorithmIdentifier: ASN1ObjectIdentifier): KeyFactory {
    let factories: KeyFactory = ArrayList()
    let pairings: Array<String> = CompositeIndex.getPairing(algorithmIdentifier)
    if (pairings == null)        {
            throw new NoSuchAlgorithmException("Cannot create KeyFactories. Unsupported algorithm identifier.") {
    }
    factories.append(helper.createKeyFactory(CompositeIndex.getBaseName(pairings[0])))
    factories.append(helper.createKeyFactory(CompositeIndex.getBaseName(pairings[1])))
    return Collections.unmodifiableList(factories)
    }

    public func getKeysSpecs(algorithmIdentifier: ASN1ObjectIdentifier, subjectPublicKeys: Array<ASN1BitString>): Array<X509EncodedKeySpec> {
    let specs: Array<X509EncodedKeySpec> = Array<X509EncodedKeySpec>(subjectPublicKeys.size)
    let keyInfos: Array<SubjectPublicKeyInfo> = Array<SubjectPublicKeyInfo>(subjectPublicKeys.size)
    let algIds: Array<AlgorithmIdentifier> = pairings[algorithmIdentifier]
    if (algIds == null)        {
            throw new IOException("Cannot create key specs. Unsupported algorithm identifier.") {
    }
    keyInfos[0] = new SubjectPublicKeyInfo(algIds[0], subjectPublicKeys[0])
    keyInfos[1] = new SubjectPublicKeyInfo(algIds[1], subjectPublicKeys[1])
    specs[0] = new X509EncodedKeySpec(keyInfos[0].getEncoded())
    specs[1] = new X509EncodedKeySpec(keyInfos[1].getEncoded())
    return specs
    }

}