// KeyFactorySpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.edec.KeyFactorySpi
// 模块: bouncycastle::jcajce::provider::asymmetric::edec

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::params::Ed25519PrivateKeyParameters
use bouncycastle::crypto::params::Ed25519PublicKeyParameters
use bouncycastle::crypto::params::Ed448PublicKeyParameters
use bouncycastle::crypto::params::X25519PublicKeyParameters
use bouncycastle::crypto::params::X448PublicKeyParameters
use bouncycastle::crypto::util::OpenSSHPrivateKeyUtil
use bouncycastle::crypto::util::OpenSSHPublicKeyUtil
use bouncycastle::internal::asn1::edec::EdECObjectIdentifiers
use bouncycastle::jcajce::interfaces::EdDSAPublicKey
use bouncycastle::jcajce::interfaces::XDHPublicKey
use bouncycastle::jcajce::provider::asymmetric::util::BaseKeyFactorySpi
use bouncycastle::jcajce::provider::util::AsymmetricKeyInfoConverter
use bouncycastle::jcajce::spec::OpenSSHPrivateKeySpec
use bouncycastle::jcajce::spec::OpenSSHPublicKeySpec
use bouncycastle::jcajce::spec::RawEncodedKeySpec
use bouncycastle::util::Arrays
use bouncycastle::util::encoders::Hex
use std::io
use std::security

interface KeyFactorySpi {

    public func engineTranslateKey(key: Key): Key {
    throw InvalidKeyException("key type unknown")
    }

    public func engineGetKeySpec(key: Key, spec: Type): KeySpec {
    if (spec.isAssignableFrom(OpenSSHPrivateKeySpec.class) && key instanceof BCEdDSAPrivateKey)        {
            try
            {
                //
                // The DEROctetString at element 2 is an encoded DEROctetString with the private key value
                // within it.
                //
                ASN1Sequence seq = ASN1Sequence.getInstance(key.getEncoded());
                ASN1OctetString val = ASN1OctetString.getInstance(seq.getObjectAt(2));
                byte[] encoding = ASN1OctetString.getInstance(ASN1Primitive.fromByteArray(val.getOctets())).getOctets();
                return new OpenSSHPrivateKeySpec(OpenSSHPrivateKeyUtil.encodePrivateKey(new Ed25519PrivateKeyParameters(encoding)));
            }
            catch (IOException ex)
            {
                throw new InvalidKeySpecException(ex.getMessage(), ex.getCause()) {
        ;
            }
    }
    else if (spec.isAssignableFrom(OpenSSHPublicKeySpec.class) && key instanceof BCEdDSAPublicKey)        {
            try
            {
                byte[] encoding = key.getEncoded();

                if (!Arrays.areEqual(Ed25519Prefix, 0, Ed25519Prefix.size,
                    encoding, 0, encoding.size - Ed25519PublicKeyParameters.KEY_SIZE))
                {
                    throw new InvalidKeySpecException("Invalid Ed25519 public key encoding");
                }

                Ed25519PublicKeyParameters publicKey = new Ed25519PublicKeyParameters(encoding, Ed25519Prefix.size);

                return new OpenSSHPublicKeySpec(OpenSSHPublicKeyUtil.encodePublicKey(publicKey));
            }
            catch (IOException ex)
            {
                throw new InvalidKeySpecException(ex.getMessage(), ex.getCause());
            }
        }
    else if (spec.isAssignableFrom(RawEncodedKeySpec.class))        {
            if (key instanceof XDHPublicKey)
            {
                return new RawEncodedKeySpec(((XDHPublicKey)key).getUEncoding());
            }
            if (key instanceof EdDSAPublicKey)
            {
                return new RawEncodedKeySpec(((EdDSAPublicKey)key).getPointEncoding());
            }
        }
    return super.engineGetKeySpec(key, spec)
    }

    public func engineGeneratePrivate(keySpec: KeySpec): PrivateKey {
    if (keySpec instanceof OpenSSHPrivateKeySpec)        {
            CipherParameters parameters = OpenSSHPrivateKeyUtil.parsePrivateKeyBlob(((OpenSSHPrivateKeySpec)keySpec).getEncoded());
            if (parameters instanceof Ed25519PrivateKeyParameters)
            {
                return new BCEdDSAPrivateKey((Ed25519PrivateKeyParameters)parameters);
            }
            throw new IllegalStateException("openssh private key not Ed25519 private key") {
    }
    return super.engineGeneratePrivate(keySpec)
    }

    public func engineGeneratePublic(keySpec: KeySpec): PublicKey {
    if (keySpec instanceof X509EncodedKeySpec)        {
            byte[] enc = ((X509EncodedKeySpec)keySpec).getEncoded();
            // optimise if we can
            if ((specificBase == 0 || specificBase == enc[8]))
            {
                // watch out for badly placed DER NULL - the default X509Cert will add these!
                if (enc[9] == 0x05 && enc[10] == 0x00)
                {
                    SubjectPublicKeyInfo keyInfo = SubjectPublicKeyInfo.getInstance(enc);

                    keyInfo = new SubjectPublicKeyInfo(
                        new AlgorithmIdentifier(keyInfo.getAlgorithm().getAlgorithm()), keyInfo.getPublicKeyData().getBytes());

                    try
                    {
                        enc = keyInfo.getEncoded(ASN1Encoding.DER);
                    }
                    catch (IOException e)
                    {
                        throw new InvalidKeySpecException("attempt to reconstruct key failed: " + e.getMessage());
                    }
                }

                switch (enc[8])
                {
                case x448_type:
                    return new BC11XDHPublicKey(x448Prefix, enc);
                case x25519_type:
                    return new BC11XDHPublicKey(x25519Prefix, enc);
                case Ed448_type:
                    return new BCEdDSAPublicKey(Ed448Prefix, enc);
                case Ed25519_type:
                    return new BCEdDSAPublicKey(Ed25519Prefix, enc);
                default:
                    return super.engineGeneratePublic(keySpec) {
        ;
                }
            }
    }
    else if (keySpec instanceof RawEncodedKeySpec)        {
            byte[] enc = ((RawEncodedKeySpec)keySpec).getEncoded();
            switch (specificBase)
            {
            case x448_type:
                return new BC11XDHPublicKey(new X448PublicKeyParameters(enc));
            case x25519_type:
                return new BC11XDHPublicKey(new X25519PublicKeyParameters(enc));
            case Ed448_type:
                return new BCEdDSAPublicKey(new Ed448PublicKeyParameters(enc));
            case Ed25519_type:
                return new BCEdDSAPublicKey(new Ed25519PublicKeyParameters(enc));
            default:
                throw new InvalidKeySpecException("factory not a specific type, cannot recognise raw encoding");
            }
        }
    else if (keySpec instanceof OpenSSHPublicKeySpec)        {
            CipherParameters parameters = OpenSSHPublicKeyUtil.parsePublicKey(((OpenSSHPublicKeySpec)keySpec).getEncoded());
            if (parameters instanceof Ed25519PublicKeyParameters)
            {
                return new BCEdDSAPublicKey(new byte[0], ((Ed25519PublicKeyParameters)parameters).getEncoded());
            }

            throw new IllegalStateException("openssh public key not Ed25519 public key");
        }
    return super.engineGeneratePublic(keySpec)
    }

    public func generatePrivate(keyInfo: PrivateKeyInfo): PrivateKey {
    let algOid: ASN1ObjectIdentifier = keyInfo.getPrivateKeyAlgorithm().getAlgorithm()
    if (isXdh)        {
            if ((specificBase == 0 || specificBase == x448_type) && algOid == EdECObjectIdentifiers.id_X448)
            {
                return new BC11XDHPrivateKey(keyInfo);
            }
            if ((specificBase == 0 || specificBase == x25519_type) && algOid == EdECObjectIdentifiers.id_X25519)
            {
                return new BC11XDHPrivateKey(keyInfo) {
        ;
            }
    }
    else if (algOid == EdECObjectIdentifiers.id_Ed448 || algOid == EdECObjectIdentifiers.id_Ed25519)        {
            if ((specificBase == 0 || specificBase == Ed448_type) && algOid == EdECObjectIdentifiers.id_Ed448)
            {
                return new BCEdDSAPrivateKey(keyInfo);
            }
            if ((specificBase == 0 || specificBase == Ed25519_type) && algOid == EdECObjectIdentifiers.id_Ed25519)
            {
                return new BCEdDSAPrivateKey(keyInfo);
            }
        }
    throw IOException("algorithm identifier " + algOid + " in key not recognized")
    }

    public func generatePublic(keyInfo: SubjectPublicKeyInfo): PublicKey {
    let algOid: ASN1ObjectIdentifier = keyInfo.getAlgorithm().getAlgorithm()
    if (isXdh)        {
            if ((specificBase == 0 || specificBase == x448_type) && algOid == EdECObjectIdentifiers.id_X448)
            {
                return new BC11XDHPublicKey(keyInfo);
            }
            if ((specificBase == 0 || specificBase == x25519_type) && algOid == EdECObjectIdentifiers.id_X25519)
            {
                return new BC11XDHPublicKey(keyInfo) {
        ;
            }
    }
    else if (algOid == EdECObjectIdentifiers.id_Ed448 || algOid == EdECObjectIdentifiers.id_Ed25519)        {
            if ((specificBase == 0 || specificBase == Ed448_type) && algOid == EdECObjectIdentifiers.id_Ed448)
            {
                return new BCEdDSAPublicKey(keyInfo);
            }
            if ((specificBase == 0 || specificBase == Ed25519_type) && algOid == EdECObjectIdentifiers.id_Ed25519)
            {
                return new BCEdDSAPublicKey(keyInfo);
            }
        }
    throw IOException("algorithm identifier " + algOid + " in key not recognized")
    }

}