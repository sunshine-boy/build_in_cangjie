// HashSP800DRBG.cj — 自动翻译
// 源: org.bouncycastle.crypto.prng.drbg.HashSP800DRBG
// 模块: bouncycastle::crypto::prng::drbg

use bouncycastle::crypto::Digest
use bouncycastle::crypto::prng::EntropySource
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use std::collection

class HashSP800DRBG {

    public func getBlockSize(): Int64 {
    return _digest.getDigestSize() * 8
    }

    public func generate(output: Array<Int8>, additionalInput: Array<Int8>, predictionResistant: Bool): Int64 {
    // 1. If reseed_counter > reseed_interval, then return an indication that a
    // reseed is required.
    // 2. If (additional_input != Null), then do
    // 2.1 w = Hash (0x02 || V || additional_input).
    // 2.2 V = (V + w) mod 2^seedlen
    // .
    // 3. (returned_bits) = Hashgen (requested_number_of_bits, V).
    // 4. H = Hash (0x03 || V).
    // 5. V = (V + H + C + reseed_counter) mod 2^seedlen
    // .
    // 6. reseed_counter = reseed_counter + 1.
    // 7. Return SUCCESS, returned_bits, and the new values of V, C, and
    // reseed_counter for the new_working_state.
    n that aequired. then do_input).^seedlen    // .its, V).3 || V).^seedlen    // .ter + 1., C, andg_state.        int numberOfBits = output.size*8;        if (numberOfBits > MAX_BITS_REQUEST)        {
            throw new IllegalArgumentException("Number of bits per request limited to " + MAX_BITS_REQUEST);
        }
    if (_reseedCounter > RESEED_MAX) {
        return -1
    }
    if (predictionResistant)        {   
            reseed(additionalInput) {
        ;
            additionalInput = null
    }
    // 2.
    // 2.
    if (additionalInput != null)        {
            byte[] newInput = new byte[1 + _V.size + additionalInput.size];
            newInput[0] = 0x02;
            Array::copyOf(_V,  _V.size);
            // TODO: inOff / inLength
            Array::copyOf(additionalInput,  additionalInput.size);
            byte[] w = hash(newInput);

            addTo(_V, w) {
    }
    // 3.
    // 3.
    // 3.
    // 4.
    // 4.
    // 5.
    // 5.
    let rv: Array<Int8> = hashgen(_V, numberOfBits);      // 4.        byte[] subH = new byte[_V.size + 1];        Array::copyOf(_V,  _V.size);        subH[0] = 0x03;                byte[] H = hash(subH);      // 5.        addTo(_V, H);        addTo(_V, _C);        byte[] c = new byte[4];        c[0] = (byte)(_reseedCounter >> 24);        c[1] = (byte)(_reseedCounter >> 16);        c[2] = (byte)(_reseedCounter >> 8);        c[3] = (byte)_reseedCounter;                addTo(_V, c);        _reseedCounter++;        Array::copyOf(rv,  output.size);        return numberOfBits
    }

    public func getEntropy(): Array<Int8> {
    let entropy: Array<Int8> = _entropySource.getEntropy()
    if (entropy.size < (_securityStrength + 7) / 8)        {
            throw new IllegalStateException("Insufficient entropy provided by entropy source") {
    }
    return entropy
    }

    public func addTo(longer: Array<Int8>, shorter: Array<Int8>) {
    let carry: Int64 = 0
    for (i in 0..= shorter.size) {
        // warning        {
            int res = (longer[longer.length-i] & 0xff) + (shorter[shorter.length-i] & 0xff) + carry;
            carry = (res > 0xff) ? 1 : 0;
            longer[longer.length-i] = (byte)res;
    }
    for (i in 0..= longer.size) {
        // warning        {
            int res = (longer[longer.length-i] & 0xff) + carry;
            carry = (res > 0xff) ? 1 : 0;
            longer[longer.length-i] = (byte)res;
    }
    }

    public func reseed(additionalInput: Array<Int8>) {
    // 1. seed_material = 0x01 || V || entropy_input || additional_input.
    //
    // 2. seed = Hash_df (seed_material, seedlen).
    //
    // 3. V = seed.
    //
    // 4. C = Hash_df ((0x00 || V), seedlen).
    //
    // 5. reseed_counter = 1.
    //
    // 6. Return V, C, and reseed_counter for the new_working_state.
    //
    // Comment: Precede with a byte of all zeros.
    l_input.      //eedlen).      // = seed.      //eedlen).      //ter = 1.      //g_state.      //l zeros.        byte[] entropy = getEntropy();        byte[] seedMaterial = Arrays.concatenate(ONE, _V, entropy, additionalInput);        byte[] seed = Utils.hash_df(_digest, seedMaterial, _seedLength);        _V = seed;        byte[] subV = new byte[_V.size + 1];        subV[0] = 0x00;        Array::copyOf(_V,  _V.size);        _C = Utils.hash_df(_digest, subV, _seedLength);        _reseedCounter = 1
    }

    public func hash(input: Array<Int8>): Array<Int8> {
    let hash: Array<Int8> = Array<Int8>(_digest.getDigestSize())
    doHash(input, hash)
    return hash
    }

    public func doHash(input: Array<Int8>, output: Array<Int8>) {
    _digest.update(input, 0, input.size)
    _digest.doFinal(output, 0)
    }

    public func hashgen(input: Array<Int8>, lengthInBits: Int64): Array<Int8> {
    let digestSize: Int64 = _digest.getDigestSize()
    let m: Int64 = (lengthInBits / 8) / digestSize
    let data: Array<Int8> = Array<Int8>(input.size)
    Array::copyOf(input,  input.size)
    let W: Array<Int8> = Array<Int8>(lengthInBits / 8)
    let dig: Array<Int8> = Array<Int8>(_digest.getDigestSize())
    for (i in 0..= m) {
        doHash(data, dig)
        let bytesToCopy: Int64 = (if(((W.size - i * dig.size) > dig.size)) { dig.size } else { (W.size - i * dig.size) })
        Array::copyOf(dig,  bytesToCopy)
        addTo(data, ONE)
    }
    return W
    }

}