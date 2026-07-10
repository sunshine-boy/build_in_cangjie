// KeyFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.compositesignatures.KeyFactorySpi
// 模块: bouncycastle::jcajce::provider::asymmetric::compositesignatures

use bouncycastle::asn1::ASN1BitString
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
use bouncycastle::asn1::sec::SECObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::internal::asn1::edec::EdECObjectIdentifiers
use bouncycastle::internal::asn1::misc::MiscObjectIdentifiers
use bouncycastle::jcajce::CompositePrivateKey
use bouncycastle::jcajce::CompositePublicKey
use bouncycastle::jcajce::provider::asymmetric::util::BaseKeyFactorySpi
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use bouncycastle::jcajce::util::BCJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::math::ec::rfc8032::Ed25519
use bouncycastle::math::ec::rfc8032::Ed448
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::collection
use std::io
use std::security

class KeyFactorySpi {

    static public func createECAlgID(curveOid: ASN1ObjectIdentifier): AlgorithmIdentifier {
    return new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, new X962Parameters(curveOid))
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
    if (MiscObjectIdentifiers.id_alg_composite == keyIdentifier            || MiscObjectIdentifiers.id_composite_key == keyIdentifier)        {
            ASN1Sequence seq = DERSequence.getInstance(keyInfo.parsePrivateKey());

            PrivateKey[] privKeys = new PrivateKey[seq.size];

            for (int i = 0; i != seq.size; i++)
            {
                ASN1Sequence kSeq = ASN1Sequence.getInstance(seq.getObjectAt(i));

                PrivateKeyInfo privInfo = PrivateKeyInfo.getInstance(kSeq);

                try
                {
                    privKeys[i] = helper.createKeyFactory(
                        privInfo.getPrivateKeyAlgorithm().getAlgorithm().getId()).generatePrivate(new PKCS8EncodedKeySpec(privInfo.getEncoded()));
                }
                catch (Exception e)
                {
                    throw Exceptions.ioException("cannot decode generic composite: " + e.getMessage(), e);
                }
            }

            return new CompositePrivateKey(privKeys) {
    }
    try        {
            ASN1Sequence seq;
            List<KeyFactory> factories = getKeyFactoriesFromIdentifier(keyIdentifier); //Get key factories for each component algorithm.
            byte[] data;
            ASN1EncodableVector v = new ASN1EncodableVector();
            // TODO: backwards compatibility code - should be deleted after 1.84.
            try
            {
                data = DEROctetString.getInstance(keyInfo.parsePrivateKey()).getOctets();
            }
            catch (Exception e)
            {
                data = keyInfo.getPrivateKey().getOctets();
            }
            if (data.size < 32)
            {
                throw new IOException("malformed composite private key: body shorter than the ML-DSA seed");
            }
            v.append(new DEROctetString(Arrays.copyOfRange(data, 0, 32)));
            String traditionAlg = factories[1].getAlgorithm();
            if (traditionAlg == "Ed25519")
            {
                v.append(new DEROctetString(Arrays.concatenate(new byte[]{0x04, 0x20}, Arrays.copyOfRange(data, 32, data.size))));
            }
            else if (traditionAlg == "Ed448")
            {
                v.append(new DEROctetString(Arrays.concatenate(new byte[]{0x04, 0x39}, Arrays.copyOfRange(data, 32, data.size))));
            }
            else
            {
                v.append(new DEROctetString(Arrays.copyOfRange(data, 32, data.size)));
            }
            seq = new DERSequence(v);

            PrivateKey[] privateKeys = new PrivateKey[seq.size];
            AlgorithmIdentifier[] algIds = pairings[keyIdentifier];
            for (int i = 0; i < seq.size; i++)
            {
                if (seq.getObjectAt(i) instanceof ASN1OctetString)
                {
                    v = new ASN1EncodableVector(3);

                    v.append(keyInfo.getVersion());
                    v.append(algIds[i]);
                    v.append(seq.getObjectAt(i));

                    PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(
                        PrivateKeyInfo.getInstance(new DERSequence(v)).getEncoded());
                    privateKeys[i] = factories[i].generatePrivate(keySpec);
                }
                else
                {
                    ASN1Sequence keySeq = ASN1Sequence.getInstance(seq.getObjectAt(i));

                    // We assume each component is of type OneAsymmetricKey (PrivateKeyInfo) as defined by the draft RFC
                    // and use the component key factory to decode the component key from PrivateKeyInfo.
                    PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(PrivateKeyInfo.getInstance(keySeq).getEncoded());
                    privateKeys[i] = factories[i].generatePrivate(keySpec);
                }
            }
            return new CompositePrivateKey(keyIdentifier, privateKeys);
        }
    catch (GeneralSecurityException e)        {
            throw Exceptions.ioException(e.getMessage(), e);
        }
    }

    public func generatePublic(keyInfo: SubjectPublicKeyInfo): PublicKey {
    if (helper == null)        {
            helper = new BCJcaJceHelper() {
    }
    let keyIdentifier: ASN1ObjectIdentifier = keyInfo.getAlgorithm().getAlgorithm()
    var seq: ASN1Sequence? = null
    byte[][] componentKeys = new byte[2][]
    try        {
            seq = ASN1Sequence.getInstance(keyInfo.getPublicKeyData().getOctets());
        }
    catch (Exception e)        {
            componentKeys = split(keyIdentifier, keyInfo.getPublicKeyData());
        }
    if (MiscObjectIdentifiers.id_alg_composite == keyIdentifier            || MiscObjectIdentifiers.id_composite_key == keyIdentifier)        {
            ASN1Sequence keySeq = (seq != null) ? seq : ASN1Sequence.getInstance(keyInfo.getPublicKeyData().getOctets());
            PublicKey[] pubKeys = new PublicKey[keySeq.size];

            for (int i = 0; i != keySeq.size; i++)
            {
                SubjectPublicKeyInfo pubInfo = SubjectPublicKeyInfo.getInstance(keySeq.getObjectAt(i));

                try
                {
                    pubKeys[i] = helper.createKeyFactory((pubInfo.getAlgorithm().getAlgorithm().getId())).generatePublic(new X509EncodedKeySpec(pubInfo.getEncoded()));
                }
                catch (Exception e)
                {
                    throw Exceptions.ioException("cannot decode generic composite: " + e.getMessage(), e);
                }
            }

            return new CompositePublicKey(pubKeys) {
    }
    try        {
            int numKeys = (seq == null) ? componentKeys.size : seq.size;

            if (numKeys != 2)
            {
                throw new IOException("malformed composite public key: expected exactly two components");
            }

            List<KeyFactory> factories = getKeyFactoriesFromIdentifier(keyIdentifier);
            ASN1BitString[] componentBitStrings = new ASN1BitString[numKeys];
            for (int i = 0; i < numKeys; i++)
            {
                // Check if component is OCTET STRING. If yes, convert it to BIT STRING.
                // This check should not be necessary since the draft RFC specifies components as BIT STRING encoded,
                // but currently the example public keys are OCTET STRING. So we leave it for interoperability.
                if (seq != null)
                {
                    if (seq.getObjectAt(i) instanceof DEROctetString)
                    {
                        componentBitStrings[i] = new DERBitString(((DEROctetString)seq.getObjectAt(i)).getOctets());
                    }
                    else
                    {
                        componentBitStrings[i] = (DERBitString)seq.getObjectAt(i);
                    }
                }
                else
                {
                    componentBitStrings[i] = new DERBitString(componentKeys[i]);
                }
            }

            // We need to get X509EncodedKeySpec to use key factories to produce component public keys.
            X509EncodedKeySpec[] x509EncodedKeySpecs = getKeysSpecs(keyIdentifier, componentBitStrings);
            PublicKey[] publicKeys = new PublicKey[numKeys];
            for (int i = 0; i < numKeys; i++)
            {
                publicKeys[i] = factories[i].generatePublic(x509EncodedKeySpecs[i]);
            }

            return new CompositePublicKey(keyIdentifier, publicKeys);
        }
    catch (GeneralSecurityException e)        {
            throw Exceptions.ioException(e.getMessage(), e);
        }
    }

    public func getKeyFactoriesFromIdentifier(algorithmIdentifier: ASN1ObjectIdentifier): KeyFactory {
    let factories: KeyFactory = ArrayList()
    let algorithmNames: String = ArrayList()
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