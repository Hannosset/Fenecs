using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

public sealed class Fenecs : IDisposable
{
	#region PUBLIC CONSTANTS
	public const uint TYPE_FENECS = 0x0010;
	public const uint TYPE_LIGHT = 0x0020;
	public const uint TYPE_RT = 0x0030;
	#endregion

	#region RC_HANDLE BITFIELD DECODING (from return_code.h)
	private const ulong RC_TYPE_MASK = 0xC000000000000000UL;
	private const ulong RC_WARNING_BIT = 0x8000000000000000UL;

	// Matches RC_SUCCESS(a): (((uint64_t)(a) & 0x8000000000000000ULL) == 0)
	private static bool IsSuccess( ulong rc ) => (rc & RC_WARNING_BIT) == 0;

	// Matches RC_FAILURE(a): (((uint64_t)(a) & 0xC000000000000000ULL) == 0xC000000000000000ULL)
	private static bool IsFailure( ulong rc ) => (rc & RC_TYPE_MASK) == RC_TYPE_MASK;

	private static uint GetRcValue( ulong rc ) => (uint)(rc & 0xFFFFFFFFUL);
	private static uint GetRcFctId( ulong rc ) => (uint)((rc >> 32) & 0x3FFUL);
	private static uint GetRcModule( ulong rc ) => (uint)((rc >> 42) & 0x3FFUL);
	private static uint GetRcLibrary( ulong rc ) => (uint)((rc >> 52) & 0x3FFUL);
	private static uint GetRcType( ulong rc ) => (uint)((rc >> 62) & 0x3UL);

	private static readonly Dictionary<uint , string> ErrorNames = new Dictionary<uint , string>
	{
		{ 0x80100000, "INVALID_DATAPTR_ERR" },
		{ 0x80200000, "INVALID_HANDLE_ERR" },
		{ 0x80300000, "INVALID_BUFFERPTR_ERR" },
		{ 0x80400000, "INVALID_SOURCE_ERR" },
		{ 0x80500000, "INVALID_TARGET_ERR" },
		{ 0x80600000, "INVALID_ARGUMENT" },
		{ 0x80700000, "INVALID_OBJECT" },
		{ 0x81100000, "INVALID_FILENAME_ERR" },
		{ 0x81200000, "INVALID_INPUT_FORMAT" },
		{ 0x81300000, "INVALID_DATA_FORMAT" },
		{ 0x82100000, "INVALID_LENGTH_ERR" },
		{ 0x82200000, "PARAMETER_OVERFLOW" },
		{ 0x82300000, "PATH_TOO_LONG_ERR" },
		{ 0x82400000, "PARAMETER_UNDERFLOW_ERR" },
		{ 0x82500000, "PARAMETER_NOT_FOUND" },
		{ 0x83100000, "NOTHING_TO_DO" },
		{ 0x83200000, "UNABLE_TO_PROCEED_ERR" },
		{ 0x83300000, "INTERNAL_ERROR" },
		{ 0x84100000, "NOT_CONNECTED" },
		{ 0x84200000, "TIMED_OUT" },
		{ 0x84300000, "INVALID_VERSION" },
		{ 0x84400000, "INVALID_SEQUENCE" },
		{ 0x84500000, "INVALID_CONTEXT" },
		{ 0x84600000, "INVALID_CHECKSUM" },
		{ 0x84700000, "INVALID_SIGNATURE" },
		{ 0x84800000, "DISCONNECTING" },
		{ 0x85000000, "CLIB_FAILURE_ERR" },
		{ 0x85180000, "OS_MEMORY_ERR" },
		{ 0x85290000, "ACCESS_DENIED" },
		{ 0x85300000, "OS_FAILURE_ERR" },
		{ 0x85400000, "FCT_FAILED" },
		{ 0x85500000, "NET_FAILURE_ERR" }
	};

	private static readonly Dictionary<uint , string> FenecsFctNames = new Dictionary<uint , string>
	{
		{ 1, "FENECS_CREATE" },
		{ 2, "VALIDATE_DRIVER" },
		{ 3, "FENECS_FOPEN" },
		{ 4, "FENECS_OPEN" },
		{ 5, "FENECS_IOCTL" },
		{ 6, "FENECS_READ" },
		{ 7, "FENECS_WRITE" },
		{ 8, "FENECS_SERIALIZE_BUFFER" },
		{ 9, "FENECS_SERIALIZE_FILE" }
	};

	private static string FormatReturnCode( ulong rc )
	{
		uint type = GetRcType( rc );
		uint lib = GetRcLibrary( rc );
		uint mod = GetRcModule( rc );
		uint fct = GetRcFctId( rc );
		uint val = GetRcValue( rc );

		string typeName = type == 0 ? "SUCCESS" : type == 1 ? "INFO" : type == 2 ? "WARNING" : "ERROR";
		string errName = ErrorNames.TryGetValue( val , out string mappedErr ) ? mappedErr : $"0x{val:X8}";
		string fctName = (lib == 2 && mod == 4 && FenecsFctNames.TryGetValue( fct , out string mappedFct ))
			? mappedFct
			: $"fct={fct}";

		return $"{typeName}: {errName} ({fctName}, lib={lib}, mod={mod}, rc=0x{rc:X16})";
	}
	#endregion

	#region FENECS.DLL INTERFACE (FENECS_EXPORTS only)
	[DllImport( "fenecs.dll" , CallingConvention = CallingConvention.Cdecl )]
	private static extern IntPtr fenecs_create( uint type );

	[DllImport( "fenecs.dll" , CallingConvention = CallingConvention.Cdecl )]
	private static extern IntPtr fenecs_open( IntPtr src );

	[DllImport( "fenecs.dll" , CallingConvention = CallingConvention.Cdecl )]
	private static extern void fenecs_close( ref IntPtr handle );

	[DllImport( "fenecs.dll" , CallingConvention = CallingConvention.Cdecl )]
	private static extern ulong fenecs_read( IntPtr fenecs , byte[] pwd , byte[] src , UIntPtr len );

	[DllImport( "fenecs.dll" , CallingConvention = CallingConvention.Cdecl )]
	private static extern ulong fenecs_serialize_buffer( IntPtr fenecs , out IntPtr dest , out UIntPtr destlen );

	[DllImport( "fenecs.dll" , CallingConvention = CallingConvention.Cdecl )]
	private static extern ulong fenecs_write( IntPtr fenecs , byte[] pwd , out IntPtr dest , out UIntPtr len );

	[DllImport( "fenecs.dll" , CallingConvention = CallingConvention.Cdecl )]
	private static extern void fenecs_free( ref IntPtr ptr );

	[DllImport( "fenecs.dll" , CallingConvention = CallingConvention.Cdecl )]
	private static extern ulong get_fenecs_last_return_code();
	#endregion

	private static byte[] DerivePwd( string passphrase )
	{
		if( passphrase == null ) throw new ArgumentNullException( nameof( passphrase ) );

		byte[] hash;
		using( SHA512 sha512 = SHA512.Create() )
		{
			hash = sha512.ComputeHash( Encoding.UTF8.GetBytes( passphrase ) );
		}

		byte[] pwd = new byte[64];
		for( int i = 0 ; i < 8 ; i++ )
		{
			BitConverter.GetBytes( BitConverter.ToUInt64( hash , i * 8 ) ).CopyTo( pwd , i * 8 );
		}
		return pwd; // little-endian 64-bit words: identical to uint64_t[8]
	}

	public static byte[] Encrypt( byte[] plain , string passphrase , uint type = TYPE_FENECS )
	{
		if( plain == null )
			throw new ArgumentNullException( nameof( plain ) );
		if( plain.Length == 0 )
			throw new ArgumentException( "Plaintext cannot be empty." , nameof( plain ) );

		byte[] pwd = DerivePwd( passphrase );
		IntPtr handle = IntPtr.Zero;
		IntPtr serializedPtr = IntPtr.Zero;

		try
		{
			handle = fenecs_create( type );
			if( handle == IntPtr.Zero )
			{
				ulong lastRc = get_fenecs_last_return_code();
				throw new InvalidOperationException( $"fenecs_create failed -> {FormatReturnCode( lastRc )}" );
			}

			ulong rcRead = fenecs_read( handle , pwd , plain , (UIntPtr)(uint)plain.Length );
			if( !IsSuccess( rcRead ) )
			{
				throw new InvalidOperationException( $"fenecs_read failed -> {FormatReturnCode( rcRead )}" );
			}

			ulong rcSer = fenecs_serialize_buffer( handle , out serializedPtr , out UIntPtr destLen );
			if( !IsSuccess( rcSer ) )
			{
				throw new InvalidOperationException( $"fenecs_serialize_buffer failed -> {FormatReturnCode( rcSer )}" );
			}

			byte[] box = new byte[checked((int)(ulong)destLen)];
			if( box.Length > 0 && serializedPtr != IntPtr.Zero )
			{
				Marshal.Copy( serializedPtr , box , 0 , box.Length );
			}
			return box;
		}
		finally
		{
			if( serializedPtr != IntPtr.Zero )
			{
				fenecs_free( ref serializedPtr );
			}
			if( handle != IntPtr.Zero )
			{
				fenecs_close( ref handle );
			}
		}
	}

	public static byte[] Decrypt( byte[] container , string passphrase )
	{
		if( container == null )
			throw new ArgumentNullException( nameof( container ) );
		if( container.Length == 0 )
			throw new ArgumentException( "Container cannot be empty." , nameof( container ) );

		byte[] pwd = DerivePwd( passphrase );
		IntPtr alignedSrc = IntPtr.Zero;
		IntPtr handle = IntPtr.Zero;
		IntPtr plainPtr = IntPtr.Zero;

		try
		{
			// AllocHGlobal guarantees at least 8-byte alignment required by fenecs_open
			alignedSrc = Marshal.AllocHGlobal( container.Length );
			Marshal.Copy( container , 0 , alignedSrc , container.Length );

			handle = fenecs_open( alignedSrc );
			if( handle == IntPtr.Zero )
			{
				ulong lastRc = get_fenecs_last_return_code();
				throw new InvalidOperationException( $"fenecs_open failed -> {FormatReturnCode( lastRc )}" );
			}

			ulong rcWrite = fenecs_write( handle , pwd , out plainPtr , out UIntPtr plainLen );
			if( !IsSuccess( rcWrite ) )
			{
				uint errVal = GetRcValue( rcWrite );
				string msg = $"fenecs_write failed -> {FormatReturnCode( rcWrite )}";

				if( (errVal & 0xfffffff0) == 0x84600000 || (errVal & 0xfffffff0) == 0x80700000 || (errVal & 0xfffffff0) == 0x85290000 )
				{
					throw new UnauthorizedAccessException( msg );
				}
				throw new InvalidOperationException( msg );
			}

			byte[] plain = new byte[checked((int)(ulong)plainLen)];
			if( plain.Length > 0 && plainPtr != IntPtr.Zero )
			{
				Marshal.Copy( plainPtr , plain , 0 , plain.Length );
			}
			return plain;
		}
		finally
		{
			if( plainPtr != IntPtr.Zero )
			{
				fenecs_free( ref plainPtr );
			}
			if( handle != IntPtr.Zero )
			{
				fenecs_close( ref handle );
			}
			if( alignedSrc != IntPtr.Zero )
			{
				Marshal.FreeHGlobal( alignedSrc );
			}
		}
	}

	public void Dispose() { }
}
