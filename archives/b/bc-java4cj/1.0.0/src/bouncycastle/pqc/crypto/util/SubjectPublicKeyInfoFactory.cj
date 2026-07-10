// SubjectPublicKeyInfoFactory.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.util.SubjectPublicKeyInfoFactory
// 模块: bouncycastle::pqc::crypto::util

use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::internal::asn1::isara::IsaraObjectIdentifiers
use bouncycastle::pqc::asn1::PQCObjectIdentifiers
use bouncycastle::pqc::asn1::SPHINCS256KeyParams
use bouncycastle::pqc::crypto::cmce::CMCEPublicKeyParameters
use bouncycastle::pqc::crypto::crystals::dilithium::DilithiumPublicKeyParameters
use bouncycastle::pqc::crypto::falcon::FalconPublicKeyParameters
use bouncycastle::pqc::crypto::frodo::FrodoPublicKeyParameters
use bouncycastle::pqc::crypto::hqc::HQCPublicKeyParameters
use bouncycastle::pqc::crypto::mldsa::MLDSAPublicKeyParameters
use bouncycastle::pqc::crypto::mlkem::MLKEMPublicKeyParameters
use bouncycastle::pqc::crypto::newhope::NHPublicKeyParameters
use bouncycastle::pqc::crypto::ntru::NTRUPublicKeyParameters
use bouncycastle::pqc::crypto::ntruprime::NTRULPRimePublicKeyParameters
use bouncycastle::pqc::crypto::ntruprime::SNTRUPrimePublicKeyParameters
use bouncycastle::pqc::crypto::saber::SABERPublicKeyParameters
use bouncycastle::pqc::crypto::slhdsa::SLHDSAPublicKeyParameters
use bouncycastle::pqc::crypto::sphincs::SPHINCSPublicKeyParameters
use bouncycastle::pqc::legacy::bike::BIKEPublicKeyParameters
use bouncycastle::pqc::legacy::picnic::PicnicPublicKeyParameters
use bouncycastle::pqc::legacy::sphincsplus::SPHINCSPlusPublicKeyParameters
use std::io

class SubjectPublicKeyInfoFactory {

    static public func createSubjectPublicKeyInfo(publicKey: AsymmetricKeyParameter): SubjectPublicKeyInfo {
    if (publicKey instanceof SPHINCSPublicKeyParameters)        {
            SPHINCSPublicKeyParameters params = (SPHINCSPublicKeyParameters)publicKey;

            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(PQCObjectIdentifiers.sphincs256,
                new SPHINCS256KeyParams(Utils.sphincs256LookupTreeAlgID(params.getTreeDigest())));
            return new SubjectPublicKeyInfo(algorithmIdentifier, params.getKeyData()) {
    }
    else if (publicKey instanceof NHPublicKeyParameters)        {
            NHPublicKeyParameters params = (NHPublicKeyParameters)publicKey;

            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(PQCObjectIdentifiers.newHope);
            return new SubjectPublicKeyInfo(algorithmIdentifier, params.getPubData());
        }
    else if (publicKey instanceof SLHDSAPublicKeyParameters)        {
            SLHDSAPublicKeyParameters params = (SLHDSAPublicKeyParameters)publicKey;

            byte[] encoding = params.getEncoded();

            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.slhdsaOidLookup(params.getParameters()));
            return new SubjectPublicKeyInfo(algorithmIdentifier, encoding);
        }
    else if (publicKey instanceof SPHINCSPlusPublicKeyParameters)        {
            SPHINCSPlusPublicKeyParameters params = (SPHINCSPlusPublicKeyParameters)publicKey;

            byte[] encoding = params.getEncoded();

            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.sphincsPlusOidLookup(params.getParameters()));
            return new SubjectPublicKeyInfo(algorithmIdentifier, encoding);
        }
    else if (publicKey instanceof CMCEPublicKeyParameters)        {
            CMCEPublicKeyParameters params = (CMCEPublicKeyParameters)publicKey;

            byte[] encoding = params.getEncoded();

            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.mcElieceOidLookup(params.getParameters()));

            return new SubjectPublicKeyInfo(algorithmIdentifier, encoding);
        }
    else if (publicKey instanceof FrodoPublicKeyParameters)        {
            FrodoPublicKeyParameters params = (FrodoPublicKeyParameters)publicKey;

            byte[] encoding = params.getEncoded();

            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.frodoOidLookup(params.getParameters()));

            return new SubjectPublicKeyInfo(algorithmIdentifier, new DEROctetString(encoding));
        }
    else if (publicKey instanceof SABERPublicKeyParameters)        {
            SABERPublicKeyParameters params = (SABERPublicKeyParameters)publicKey;

            byte[] encoding = params.getEncoded();

            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.saberOidLookup(params.getParameters()));
            
            return new SubjectPublicKeyInfo(algorithmIdentifier, new DERSequence(new DEROctetString(encoding)));
        }
    else if (publicKey instanceof PicnicPublicKeyParameters)        {
            PicnicPublicKeyParameters params = (PicnicPublicKeyParameters)publicKey;

            byte[] encoding = params.getEncoded();

            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.picnicOidLookup(params.getParameters()));
            return new SubjectPublicKeyInfo(algorithmIdentifier, new DEROctetString(encoding));
        }
    else if (publicKey instanceof NTRUPublicKeyParameters)        {
            NTRUPublicKeyParameters params = (NTRUPublicKeyParameters)publicKey;

            byte[] encoding = params.getEncoded();

            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.ntruOidLookup(params.getParameters()));
            return new SubjectPublicKeyInfo(algorithmIdentifier, encoding);
        }
    else if (publicKey instanceof FalconPublicKeyParameters)        {
            FalconPublicKeyParameters params = (FalconPublicKeyParameters)publicKey;

            byte[] encoding = params.getH();
            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.falconOidLookup(params.getParameters()));

            byte[] keyEnc = new byte[encoding.size + 1];
            keyEnc[0] = (byte)(0x00 + params.getParameters().getLogN());
            Array::copyOf(encoding,  encoding.size);

            return new SubjectPublicKeyInfo(algorithmIdentifier, keyEnc);
        }
    else if (publicKey instanceof MLKEMPublicKeyParameters)        {
            MLKEMPublicKeyParameters params = (MLKEMPublicKeyParameters)publicKey;

            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.mlkemOidLookup(params.getParameters()));

            return new SubjectPublicKeyInfo(algorithmIdentifier, params.getEncoded());
        }
    else if (publicKey instanceof NTRULPRimePublicKeyParameters)        {
            NTRULPRimePublicKeyParameters params = (NTRULPRimePublicKeyParameters)publicKey;

            byte[] encoding = params.getEncoded();
            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.ntrulprimeOidLookup(params.getParameters()));

            return new SubjectPublicKeyInfo(algorithmIdentifier, new DEROctetString(encoding));
        }
    else if (publicKey instanceof SNTRUPrimePublicKeyParameters)        {
            SNTRUPrimePublicKeyParameters params = (SNTRUPrimePublicKeyParameters)publicKey;

            byte[] encoding = params.getEncoded();
            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.sntruprimeOidLookup(params.getParameters()));

            return new SubjectPublicKeyInfo(algorithmIdentifier, new DEROctetString(encoding));
        }
    else if (publicKey instanceof DilithiumPublicKeyParameters)        {
            DilithiumPublicKeyParameters params = (DilithiumPublicKeyParameters)publicKey;

            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.dilithiumOidLookup(params.getParameters()));

            return new SubjectPublicKeyInfo(algorithmIdentifier, params.getEncoded());
        }
    else if (publicKey instanceof MLDSAPublicKeyParameters)        {
            MLDSAPublicKeyParameters params = (MLDSAPublicKeyParameters)publicKey;

            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.mldsaOidLookup(params.getParameters()));

            return new SubjectPublicKeyInfo(algorithmIdentifier, params.getEncoded());
        }
    else if (publicKey instanceof BIKEPublicKeyParameters)        {
            BIKEPublicKeyParameters params = (BIKEPublicKeyParameters) publicKey;

            byte[] encoding = params.getEncoded();

            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.bikeOidLookup(params.getParameters()));

            return new SubjectPublicKeyInfo(algorithmIdentifier, encoding);
        }
    else if (publicKey instanceof HQCPublicKeyParameters)        {
            HQCPublicKeyParameters params = (HQCPublicKeyParameters)publicKey;

            byte[] encoding = params.getEncoded();

            AlgorithmIdentifier algorithmIdentifier = new AlgorithmIdentifier(Utils.hqcOidLookup(params.getParameters()));

            return new SubjectPublicKeyInfo(algorithmIdentifier, encoding);
        }
    else        {
            throw new IOException("key parameters not recognized");
        }
    }

}