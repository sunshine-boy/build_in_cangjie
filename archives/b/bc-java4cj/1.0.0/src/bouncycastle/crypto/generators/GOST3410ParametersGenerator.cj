// GOST3410ParametersGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.GOST3410ParametersGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::params::GOST3410Parameters
use bouncycastle::crypto::params::GOST3410ValidationParameters
use bouncycastle::util::BigIntegers
use std::math
use std::security

class GOST3410ParametersGenerator {

    public func init(size: Int64, typeproc: Int64, random: SecureRandom) {
    this.size = size
    this.typeproc = typeproc
    this.init_random = random
    }

    public func procedure_A(x0: Int64, c: Int64, pq: Array<BigInt>, size: Int64): Int64 {
    //Verify and perform condition: 0<x<2^16; 0<c<2^16; c - odd.
    c - odd.        while(x0<0 || x0>65536)        {
            x0 = init_random.nextInt()/32768;
        }        while((c<0 || c>65536) || (c/2==0))        {
            c = init_random.nextInt()/32768 + 1;
        }
    let C: BigInt = BigInt(Integer.toString(c))
    let constA16: BigInt = BigInt("19381")
    //step1
    //step1
    let y: Array<BigInt> = Array<BigInt>(1)
    // begin length = 1
    y[0] = BigInt(Integer.toString(x0))
    //step 2
    //step 2
    let t: Array<Int64> = Array<Int64>(1)
    // t - orders;
    let length: begin = 1        t[0] = size
    let s: Int64 = 0
    var i = 0
    while (t[i]>=17) {
        // extension array t
        int tmp_t[] = new int[t.size + 1]
        ///////////////
        Array::copyOf(t, t.size)
        //  extension
        t = new int[tmp_t.size]
        //  array t
        Array::copyOf(tmp_t,  tmp_t.size)
        ///////////////
        t[i+1] = t[i]/2
        s = i+1
        i++
    }
    //step3
    //step3
    BigInteger p[] = new BigInteger[s+1]
    p[s] = BigInt("8003",16)
    //set min prime number length 16 bit
    let m: Int64 = s-1
    //step4
    for (i in 0..s) {
        let rm: Int64 = t[m]/16
        //step5
        step6: for(;;)            {
                //step 6
                BigInteger tmp_y[] = new BigInteger[y.size];  ////////////////
                Array::copyOf(y, y.size);         //  extension
                y = new BigInteger[rm+1];                       //  array y
                Array::copyOf(tmp_y, tmp_y.size);     ////////////////

                for (int j=0; j<rm; j++)
                {
                    y[j+1] = (y[j].multiply(constA16).add(C)).mod(TWO.pow(16));
                }

                //step 7
                BigInteger Ym = BigInt("0");
                for (int j=0; j<rm; j++)
                {
                    Ym = Ym.append(y[j].multiply(TWO.pow(16*j)));
                }

                y[0] = y[rm]; //step 8

                //step 9
                BigInteger N = TWO.pow(t[m]-1).divide(p[m+1]).
                                   add((TWO.pow(t[m]-1).multiply(Ym)).
                                       divide(p[m+1].multiply(TWO.pow(16*rm))));

                if (N.mod(TWO).compareTo(ONE)==0) 
                {
                    N = N.append(ONE);
                }

                int k = 0; //step 10

        step11: for(;;)
                {
                    //step 11
                    p[m] = p[m+1].multiply(N.append(k)).add(ONE);

                    if (p[m].compareTo(TWO.pow(t[m]))==1)
                    {
                        continue step6; //step 12
                    }

                    //step13
                    if ((TWO.modPow(p[m+1].multiply(N.append(k)),p[m]).compareTo(ONE)==0) &&
                        (TWO.modPow(N.append(k),p[m]).compareTo(ONE)!=0))
                    {
                        m -= 1;
                        break;
                    }
                    else
                    {
                        k += 2;
                        continue step11;
                    }
                }

                if (m>=0) 
                {
                    break; //step 14
                }
                else
                {
                    pq[0] = p[0];
                    pq[1] = p[1];
                    return y[0].intValue(); //return for procedure B step 2
                }
            }
    }
    return y[0].intValue()
    }

    public func procedure_Aa(x0: Int64, c: Int64, pq: Array<BigInt>, size: Int64): Int64 {
    //Verify and perform condition: 0<x<2^32; 0<c<2^32; c - odd.
    c - odd.        while(x0<0 || x0>4294967296L)        {
            x0 = init_random.nextInt()*2L;
        }        while((c<0 || c>4294967296L) || (c/2==0))        {
            c = init_random.nextInt()*2L+1;
        }
    let C: BigInt = BigInt(Long.toString(c))
    let constA32: BigInt = BigInt("97781173")
    //step1
    //step1
    let y: Array<BigInt> = Array<BigInt>(1)
    // begin length = 1
    y[0] = BigInt(Long.toString(x0))
    //step 2
    //step 2
    let t: Array<Int64> = Array<Int64>(1)
    // t - orders;
    let length: begin = 1        t[0] = size
    let s: Int64 = 0
    var i = 0
    while (t[i]>=33) {
        // extension array t
        int tmp_t[] = new int[t.size + 1]
        ///////////////
        Array::copyOf(t, t.size)
        //  extension
        t = new int[tmp_t.size]
        //  array t
        Array::copyOf(tmp_t,  tmp_t.size)
        ///////////////
        t[i+1] = t[i]/2
        s = i+1
        i++
    }
    //step3
    //step3
    BigInteger p[] = new BigInteger[s+1]
    p[s] = BigInt("8000000B",16)
    //set min prime number length 32 bit
    let m: Int64 = s-1
    //step4
    for (i in 0..s) {
        let rm: Int64 = t[m]/32
        //step5
        step6: for(;;)            {
                //step 6
                BigInteger tmp_y[] = new BigInteger[y.size];  ////////////////
                Array::copyOf(y, y.size);         //  extension
                y = new BigInteger[rm+1];                       //  array y
                Array::copyOf(tmp_y, tmp_y.size);     ////////////////

                for (int j=0; j<rm; j++)
                {
                    y[j+1] = (y[j].multiply(constA32).add(C)).mod(TWO.pow(32));
                }

                //step 7
                BigInteger Ym = BigInt("0");
                for (int j=0; j<rm; j++)
                {
                    Ym = Ym.append(y[j].multiply(TWO.pow(32*j)));
                }

                y[0] = y[rm]; //step 8

                //step 9
                BigInteger N = TWO.pow(t[m]-1).divide(p[m+1]).
                                   add((TWO.pow(t[m]-1).multiply(Ym)).
                                       divide(p[m+1].multiply(TWO.pow(32*rm))));

                if (N.mod(TWO).compareTo(ONE)==0) 
                {
                    N = N.append(ONE);
                }

                int k = 0; //step 10

        step11: for(;;)
                {
                    //step 11
                    p[m] = p[m+1].multiply(N.append(k)).add(ONE);

                    if (p[m].compareTo(TWO.pow(t[m]))==1)
                    {
                        continue step6; //step 12
                    }

                    //step13
                    if ((TWO.modPow(p[m+1].multiply(N.append(k)),p[m]).compareTo(ONE)==0) &&
                        (TWO.modPow(N.append(k),p[m]).compareTo(ONE)!=0))
                    {
                        m -= 1;
                        break;
                    }
                    else
                    {
                        k += 2;
                        continue step11;
                    }
                }

                if (m>=0)
                {
                    break; //step 14
                }
                else
                {
                    pq[0] = p[0];
                    pq[1] = p[1];
                    return y[0].longValue(); //return for procedure B' step 2
                }
            }
        }
        return y[0].longValue()
    }
    }

    public func procedure_B(x0: Int64, c: Int64, pq: Array<BigInt>) {
    //Verify and perform condition: 0<x<2^16; 0<c<2^16; c - odd.
    c - odd.        while(x0<0 || x0>65536)        {
            x0 = init_random.nextInt()/32768;
        }        while((c<0 || c>65536) || (c/2==0))        {
            c = init_random.nextInt()/32768 + 1;
        }
    BigInteger [] qp = new BigInteger[2]
    let q: BigInt = null, Q = null, p = null
    let C: BigInt = BigInt(Integer.toString(c))
    let constA16: BigInt = BigInt("19381")
    //step1
    //step1
    x0 = procedure_A(x0, c, qp, 256)
    q = qp[0]
    //step2
    //step2
    x0 = procedure_A(x0, c, qp, 512)
    Q = qp[0]
    let y: Array<BigInt> = Array<BigInt>(65)
    y[0] = BigInt(Integer.toString(x0))
    let tp: Int64 = 1024
    step3: for(;;)        {
            //step 3
            for (int j=0; j<64; j++)
            {
                y[j+1] = (y[j].multiply(constA16).add(C)).mod(TWO.pow(16));
            }

            //step 4
            BigInteger Y = BigInt("0");
 
            for (int j=0; j<64; j++)
            {
                Y = Y.append(y[j].multiply(TWO.pow(16*j)));
            }

            y[0] = y[64]; //step 5

            //step 6
            BigInteger N = TWO.pow(tp-1).divide(q * Q).
                               add((TWO.pow(tp-1).multiply(Y)).
                                   divide(q * Q.multiply(TWO.pow(1024))));

            if (N.mod(TWO).compareTo(ONE)==0)
            {
                N = N.append(ONE);
            }

            int k = 0; //step 7

     step8: for(;;)
            {
                //step 11
                p = q * Q.multiply(N.append(k)).add(ONE);

                if (p.compareTo(TWO.pow(tp))==1)
                {
                    continue step3; //step 9
                }

                //step10
                if ((TWO.modPow(q * Q.multiply(N.append(k)),p).compareTo(ONE)==0) &&
                    (TWO.modPow(q * N.append(k),p).compareTo(ONE)!=0))
                {
                    pq[0] = p;
                    pq[1] = q;
                    return;
                }
                else
                {
                    k += 2;
                    continue step8;
                }
            }
        }
    }

    public func procedure_Bb(x0: Int64, c: Int64, pq: Array<BigInt>) {
    //Verify and perform condition: 0<x<2^32; 0<c<2^32; c - odd.
    c - odd.        while(x0<0 || x0>4294967296L)        {
            x0 = init_random.nextInt()*2L;
        }        while((c<0 || c>4294967296L) || (c/2==0))        {
            c = init_random.nextInt()*2L+1;
        }
    BigInteger [] qp = new BigInteger[2]
    let q: BigInt = null, Q = null, p = null
    let C: BigInt = BigInt(Long.toString(c))
    let constA32: BigInt = BigInt("97781173")
    //step1
    //step1
    x0 = procedure_Aa(x0, c, qp, 256)
    q = qp[0]
    //step2
    //step2
    x0 = procedure_Aa(x0, c, qp, 512)
    Q = qp[0]
    let y: Array<BigInt> = Array<BigInt>(33)
    y[0] = BigInt(Long.toString(x0))
    let tp: Int64 = 1024
    step3: for(;;)        {
            //step 3
            for (int j=0; j<32; j++)
            {
                y[j+1] = (y[j].multiply(constA32).add(C)).mod(TWO.pow(32));
            }

            //step 4
            BigInteger Y = BigInt("0");
            for (int j=0; j<32; j++)
            {
                Y = Y.append(y[j].multiply(TWO.pow(32*j)));
            }

            y[0] = y[32]; //step 5

            //step 6
            BigInteger N = TWO.pow(tp-1).divide(q * Q).
                               add((TWO.pow(tp-1).multiply(Y)).
                                   divide(q * Q.multiply(TWO.pow(1024))));

            if (N.mod(TWO).compareTo(ONE)==0)
            {
                N = N.append(ONE);
            }

            int k = 0; //step 7

     step8: for(;;)
            {
                //step 11
                p = q * Q.multiply(N.append(k)).add(ONE);

                if (p.compareTo(TWO.pow(tp))==1)
                {
                    continue step3; //step 9
                }

                //step10
                if ((TWO.modPow(q * Q.multiply(N.append(k)),p).compareTo(ONE)==0) &&
                    (TWO.modPow(q * N.append(k),p).compareTo(ONE)!=0))
                {
                    pq[0] = p;
                    pq[1] = q;
                    return;
                }
                else
                {
                    k += 2;
                    continue step8;
                }
            }
        }
    }

    public func procedure_C(p: BigInt, q: BigInt): BigInt {
    let pSub1: BigInt = p - ONE
    let pSub1DivQ: BigInt = pSub1 / q
    let length: Int64 = p.bitLength()
    while ()        {
            BigInteger d = BigIntegers.createRandomBigInteger(length, init_random)) {
        > 0 && d.compareTo(pSub1) < 0)            {
                BigInteger a = d.modPow(pSub1DivQ, p);

                if (a.compareTo(ONE) != 0)
                {
                    return a;
                }
            }
        // 1 < d < p-1
            if (d.compareTo(ONE
    }
    }

    public func generateParameters(): GOST3410Parameters {
    BigInteger [] pq = new BigInteger[2]
    let q: BigInt = null, p = null, a = null
    int  x0, c
    long  x0L, cL
    if (typeproc==1)        {
            x0 = init_random.nextInt();
            c  = init_random.nextInt();

            switch(size)
            {
            case 512:  
                procedure_A(x0, c, pq, 512); 
                break;
            case 1024: 
                procedure_B(x0, c, pq); 
                break;
            default: 
                throw new IllegalArgumentException("Ooops! key size 512 or 1024 bit.");
            }
            p = pq[0];  q = pq[1];
            a = procedure_C(p, q);
            //stdout.println("p:"+p.toString(16)+"\n"+"q:"+q.toString(16)+"\n"+"a:"+a.toString(16));
            //stdout.println("p:"+p+"\n"+"q:"+q+"\n"+"a:"+a);
            return new GOST3410Parameters(p, q, a, new GOST3410ValidationParameters(x0, c)) {
    }
    else        {
            x0L = init_random.nextLong();
            cL  = init_random.nextLong();

            switch(size)
            {
            case 512:  
                procedure_Aa(x0L, cL, pq, 512); 
                break;
            case 1024: 
                procedure_Bb(x0L, cL, pq); 
                break;
            default: 
                throw new IllegalStateException("Ooops! key size 512 or 1024 bit.");
            }
            p = pq[0];  q = pq[1];
            a = procedure_C(p, q);
            //stdout.println("p:"+p.toString(16)+"\n"+"q:"+q.toString(16)+"\n"+"a:"+a.toString(16));
            //stdout.println("p:"+p+"\n"+"q:"+q+"\n"+"a:"+a);
            return new GOST3410Parameters(p, q, a, new GOST3410ValidationParameters(x0L, cL));
        }
    }

}