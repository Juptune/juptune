/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 * Author: Bradley Chatha
 */
module juptune.crypto2.openssl.wrapper.parambuilder;

import juptune.core.util : Result;

struct OpenSslParametersBase(bool isSensitive)
{
    import juptune.crypto2.openssl.binding         : OSSL_PARAM, OSSL_PARAM_BLD;
    import juptune.crypto2.openssl.wrapper.helpers : opensslErrorToResult;

    private
    {
        OSSL_PARAM* _handle;
    }

    @disable this(this);

    ~this() @trusted @nogc nothrow
    {
        import juptune.crypto2.openssl.binding : OSSL_PARAM_free, OSSL_PARAM_clear_free;

        if(!this._handle)
            return;

        static if(isSensitive)
            OSSL_PARAM_clear_free(this._handle);
        else
            OSSL_PARAM_free(this._handle);

        this._handle = null;
    }

    private Result fromBuilder(OSSL_PARAM_BLD* builder) @trusted @nogc nothrow
    in(this._handle is null)
    in(builder !is null)
    {
        import juptune.crypto2.openssl.binding : OSSL_PARAM_BLD_to_param;

        auto result = OSSL_PARAM_BLD_to_param(builder);
        if(result is null)
            return opensslErrorToResult("when converting parameter builder to parameter array (OSSL_PARAM_BLD_to_param)"); // @suppress(dscanner.style.long_line)

        this._handle = result;
        return Result.noError;
    }

    package(juptune.crypto2) OSSL_PARAM* handle() => this._handle;
}

/// Uses OpenSSL's secure heap for allocation and deallocation zeroes out the underlying memory.
alias OpenSslParametersSensitive = OpenSslParametersBase!true;

/// Uses standard memory allocation & deallocation.
alias OpenSslParameters = OpenSslParametersBase!false;

Result opensslBuildParameters(ParameterInfoT, OpenSslParametersT)(
    scope ref ParameterInfoT info, 
    scope out OpenSslParametersT output
) @trusted @nogc nothrow
if(is(ParameterInfoT == struct) && is(OpenSslParametersT : OpenSslParametersBase!_, bool _))
{
    import std.typecons : Nullable;

    import juptune.crypto2.openssl.binding : 
        OSSL_PARAM_BLD_new, 
        OSSL_PARAM_BLD_free,
        OSSL_PARAM_BLD_push_BN,
        OSSL_PARAM_BLD_push_octet_string,
        OSSL_PARAM_BLD_push_utf8_string
    ;
    import juptune.crypto2.openssl.wrapper.bignum : 
        OpenSslBigNum,
        OpenSslBigNumSensitive
    ;
    import juptune.crypto2.openssl.wrapper.helpers : opensslErrorToResult;

    scope builder = OSSL_PARAM_BLD_new();
    if(builder is null)
        return opensslErrorToResult("when creating parameter builder (OSSL_PARAM_BLD_new) for ParameterInfoT: "~ParameterInfoT.stringof); // @suppress(dscanner.style.long_line)
    scope(exit) OSSL_PARAM_BLD_free(builder);

    Result put(string FieldName, FieldT)(scope ref FieldT fieldValue)
    {
        __gshared immutable FieldNameStatic = FieldName;

        static if(is(FieldT : Nullable!RealType, RealType))
        {
            if(!fieldValue.isNull)
                return put!FieldName(fieldValue.get);
        }
        else static if(is(FieldT : RealType*, RealType))
        {
            assert(fieldValue !is null, "Field "~FieldName~" of type "~FieldT.stringof~" cannot be null");
            return put!FieldName(*fieldValue);
        }
        else static if(is(FieldT : const(ubyte)[]))
        {
            auto result = OSSL_PARAM_BLD_push_octet_string(
                builder, 
                FieldNameStatic.ptr, 
                fieldValue.ptr, 
                fieldValue.length,
            );
            if(result != 1)
                return opensslErrorToResult("failed to push ubyte[] into parameter buffer for field "~FieldName);
        }
        else static if(is(FieldT : const(char)[]))
        {
            auto result = OSSL_PARAM_BLD_push_utf8_string(
                builder, 
                FieldNameStatic.ptr, 
                fieldValue.ptr, 
                fieldValue.length,
            );
            if(result != 1)
                return opensslErrorToResult("failed to push string into parameter buffer for field "~FieldName);
        }
        else static if(is(FieldT == OpenSslBigNum) || is(FieldT == OpenSslBigNumSensitive))
        {
            auto result = OSSL_PARAM_BLD_push_BN(
                builder, 
                FieldNameStatic.ptr,
                fieldValue.handle,
            );
            if(result != 1)
                return opensslErrorToResult("failed to push string into parameter buffer for field "~FieldName);
        }
        else static assert(false, "Unhandled type "~FieldT.stringof~" for field "~FieldName);
        return Result.noError;
    }

    static foreach(i; 0..info.tupleof.length)
    {{
        enum FieldName       = __traits(identifier, info.tupleof[i]);
        scope ref fieldValue = __traits(getMember, info, FieldName);

        auto result = put!FieldName(fieldValue);
        if(result.isError)
            return result;
    }}

    return output.fromBuilder(builder);
}