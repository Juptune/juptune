/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 * Author: Bradley Chatha
 */
module juptune.crypto2.openssl.wrapper.bignum;

import juptune.core.util : Result;

/++
 + A RAII wrapper around OpenSSL's `BIGNUM` type.
 +
 + This wrapper will automatically free the the BIGNUM handle once it is destroyed.
 + ++/
struct OpenSslBigNumBase(bool isSensitive)
{
    import juptune.crypto2.openssl.binding.bn : BIGNUM, BN_new, BN_free, BN_secure_new, BN_clear_free, BN_bin2bn;

    private
    {
        BIGNUM* _handle;
    }

    @disable this(this);

    this(scope ref return inout typeof(this) other) @trusted inout
    {
        this._handle = other._handle;
    }

    ~this() @nogc nothrow
    {
        if(!this._handle)
            return;

        static if(isSensitive)
            BN_clear_free(this._handle);
        else
            BN_free(this._handle);

        this._handle = null;
    }

    /++
     + Converts a number that's stored as Big Endian bytes 
     + (e.g. the same format as a native big endian number... just over a large byte array)
     + into a BIGNUM.
     +
     + Notes:
     +  `bigEndianBytes` effectively gets copied, so no need to keep it alive.
     +
     +  If this BIGNUM is sensitive then it's recommended to zero out the memory for `bigEndianBytes` as soon as possible.
     +
     + Params:
     +  bigEndianBytes = The bytes to convert, in Big Endian format.
     + 
     + Returns:
     +  The resulting, wrapped, BIGNUM.
     + ++/
    static typeof(this) fromBigEndianBytes(scope const(ubyte)[] bigEndianBytes) @nogc nothrow
    in(bigEndianBytes.length <= int.max)
    {
        static if(isSensitive)
            auto handle = BN_secure_new();
        else
            auto handle = BN_new();

        if(bigEndianBytes.length > 0)
        {
            scope ptr = BN_bin2bn(bigEndianBytes.ptr, cast(int)bigEndianBytes.length, handle);
            assert(ptr !is null, "bug: ptr is null?");
            assert(ptr is handle, "bug: ptr !is handle?");
        }

        return typeof(this)(handle);
    }
    ///
    unittest
    {
        typeof(this).fromBigEndianBytes([0]);
        typeof(this).fromBigEndianBytes([0xDE, 0xAD, 0xBE, 0xEF]);
        typeof(this).fromBigEndianBytes([0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00]); // @suppress(dscanner.style.long_line)
    }

    package(juptune.crypto2) BIGNUM* handle() => this._handle;
}

/// Uses OpenSSL's secure heap for allocation and deallocation zeroes out the underlying memory.
alias OpenSslBigNumSensitive = OpenSslBigNumBase!true;

/// Uses standard memory allocation & deallocation.
alias OpenSslBigNum = OpenSslBigNumBase!false;