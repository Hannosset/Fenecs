/**
 *  PROJECT Shangri-La Network
 *    @file return_code.h
 *   @brief return code format definition
 *  @author Christophe Yves Marie Auguste Hannosset
 *    @date 2027/01/01
 * @version 1.0
 * ------------------------------------------------------
 * @section License
 * Copyright 2027 Christophe Yves Marie Auguste Hannosset
 * --------------------------------------------------------------------------------------------------------------------------------------
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at: http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and limitations under the License.
 * ---------------------------------------------------------------------------------------------------------------------------------------
 **/
#ifndef __RETURNCODE_H_INCLUDED__
#define __RETURNCODE_H_INCLUDED__

typedef uint64_t RC_HANDLE;

/**
 *	\brief 1 for step trace , 2 for full verbose
 */
DECLARE uint_fast8_t APICALL TraceFlag;

/**
 *  Return code types
 */
#define RCT_SUCCESS		0
#define	RCT_INFO		1
#define	RCT_WARNING		2
#define RCT_ERROR		3

 /**
  *  Library ID
  */
#define	RCL_SYSCORE		0
#define RCL_XC			1
#define RCL_CRYPT		2
#define RCL_SNI			3
#define RCL_SONI		4

  /**
   *  Module ID module XC
   */
#define	RCM_DATETIME		1
#define RCM_GENLINKEDLIST	(RCM_DATETIME + 1)
#define RCM_TEXT			(RCM_GENLINKEDLIST + 1)
#define RCM_ARRAY			(RCM_TEXT + 1)
#define RCM_VARARRAY		(RCM_ARRAY + 1)
#define RCM_FSYSINFO		(RCM_VARARRAY + 1)
#define RCM_REACTS			(RCM_FSYSINFO + 1)
#define RCM_BFILE			(RCM_REACTS + 1)
#define RCM_XCEND			(RCM_BFILE + 1)
   /**
	*  module crypt
	*/
#define RCM_HASH			(1)
#define RCM_TRIVIUM			(RCM_HASH + 1)
#define RCM_LFSR			(RCM_TRIVIUM + 1)
#define RCM_FENECS			(RCM_LFSR + 1)
#define RCM_RSA				(RCM_FENECS + 1)
#define RCM_MPIA			(RCM_RSA + 1)
#define RCM_CRYPTEND		(RCM_MPIA + 1)
	/**
	 *  module SNI
	 */
#define RCM_TRANSPORT		1
#define RCM_SHIELD			(RCM_TRANSPORT + 1)
#define RCM_SESSION			(RCM_SHIELD + 1)
#define RCM_AUTHENTICATE	(RCM_SESSION + 1)
#define RCM_PRESENTATION	(RCM_AUTHENTICATE + 1)
#define RCM_APPLICATION		(RCM_PRESENTATION + 1)
#define RCM_CLIENT			(RCM_APPLICATION + 1)
#define RCM_SERVER			(RCM_CLIENT + 1)
#define RCM_SNI				(RCM_SERVER + 1)
#define RCM_SLN_PROTOCOL	(RCM_SNI + 1)
#define RCM_FIX_PROTOPCOL	(RCM_SLN_PROTOCOL + 1)
#define RCM_SNI_END			(RCM_FIX_PROTOPCOL + 1)

	 /**
	  *  Function ID
	  */
	  ////////////////////////////////////////////////// XC
	  /**
	   *  DATETIME
	   */
#define RCFID_DATETIME			1
#define RCFID_FROMBINARY		(RCFID_DATETIME + 1)
#define RCFID_FILETIME2DATETIME	(RCFID_DATETIME + 1)
#define RCFID_NORMALIZE			(RCFID_FILETIME2DATETIME + 1)
#define RCFID_TOLOCAL			(RCFID_NORMALIZE + 1)
#define RCFID_TOUTC				(RCFID_TOLOCAL + 1)
#define RCFID_SETLOCAL			(RCFID_TOUTC + 1)
#define RCFID_ADDSECONDS		(RCFID_SETLOCAL + 1)
#define RCFID_ADDMINUTES		(RCFID_ADDSECONDS + 1)
#define RCFID_ADDHOURS			(RCFID_ADDMINUTES + 1)
#define RCFID_ADDDAYS			(RCFID_ADDHOURS + 1)
#define RCFID_ADDMONTHS			(RCFID_ADDDAYS + 1)
#define RCFID_ADDYEARS			(RCFID_ADDMONTHS + 1)
#define RCFID_PARSEDATETIME		(RCFID_ADDYEARS + 1)
#define RCFID_PARSEDATE			(RCFID_PARSEDATETIME + 1)
#define RCFID_PARSETIME			(RCFID_PARSEDATE + 1)
#define RCFID_SETUTC			(RCFID_PARSETIME + 1)
#define RCFID_FMTDATETIME		(RCFID_SETUTC + 1)
#define RCFID_FMTSHORTDATETIME	(RCFID_FMTDATETIME + 1)
#define RCFID_FMTDATE			(RCFID_FMTSHORTDATETIME + 1)
#define RCFID_FMTSHORTDATE		(RCFID_FMTDATE + 1)
#define RCFID_FMTTIME			(RCFID_FMTSHORTDATE + 1)
#define RCFID_FMTSHORTTIME		(RCFID_FMTTIME + 1)
#define RCFID_ENDDATETIME		(RCFID_FMTSHORTTIME + 1)
	   /**
		*  ARRAY
		*/
#define RCF_OPEN_ARRAY		    1
#define RCF_ARRAY_IOCTL	        (RCF_OPEN_ARRAY + 1)
#define RCF_WRITE_ARRAY		    (RCF_ARRAY_IOCTL + 1)
#define RCF_READ_ARRAY		    (RCF_WRITE_ARRAY + 1)

		/**
		 *  VAR_ARRAY
		 */
#define RCFID_CLEARARRAY		1
#define RCFID_DESTROYARRAY		(RCFID_CLEARARRAY + 1)
#define RCFID_RESIZEPOLICY		(RCFID_DESTROYARRAY + 1)
#define RCFID_ALLOT				(RCFID_RESIZEPOLICY + 1)
#define RCFID_ASSIGN			(RCFID_ALLOT + 1)
#define RCFID_APPEND			(RCFID_ASSIGN + 1)
#define RCFID_INSERT			(RCFID_APPEND + 1)
#define RCFID_REMOVE			(RCFID_INSERT + 1)
#define RCFID_QUICKSORT			(RCFID_REMOVE + 1)
#define RCFID_FINDBEST			(RCFID_QUICKSORT + 1)
#define RCFID_ENDDYNARRAY		(RCFID_FINDBEST + 1)
		 /**
		  *  LEXICAL ANALYSER
		  */
#define RCFID_RELEASELEXICALCONTEXT	1
#define RCFID_SETUPLEXICALANALYZER	(RCFID_RELEASELEXICALCONTEXT + 1)
#define RCFID_ENDLEXICAL			(RCFID_SETUPLEXICALANALYZER + 1)
		  /**
		   *  SEMANTIC
		   */
#define RCFID_RELEASEMATICCONTEXT	1
#define RCFID_ENDSEMANTIC			(RCFID_RELEASEMATICCONTEXT + 1)
		   /**
			*  PARSE
			*/
#define RCFID_RELEAPARSECONTEXT		1
#define RCFID_DESTROYPARSETREE		(RCFID_RELEAPARSECONTEXT + 1)
#define RCFID_ENDPARSE				(RCFID_DESTROYPARSETREE + 1)
			//////////////////////////////////// CRYPT
			/**
			 *  LFSR
			 */
#define RCFID_LFSRWRITE			1
#define RCFID_LFSRREAD			(RCFID_LFSRWRITE + 1)
#define RCFID_LFSRPEEK			(RCFID_LFSRREAD + 1)
#define RCFID_LFSRFLUSH			(RCFID_LFSRPEEK + 1)
#define RCFID_ENDLFSR			(RCFID_LFSRFLUSH + 1)
			 /**
			  *  Trivium
			  */
#define RCFID_TRVMWRITE			1
#define RCFID_TRVMREAD			(RCFID_TRVMWRITE + 1)
#define RCFID_TRVMPEEK			(RCFID_TRVMREAD + 1)
#define RCFID_TRVMFLUSH			(RCFID_TRVMPEEK + 1)
#define RCFID_TRVMMAC			(RCFID_TRVMFLUSH + 1)
#define RCFID_ENDTRWVM			(RCFID_TRVMMAC + 1)
			  /**
			   *  FENECS
			   */
#define RCFID_FENECS_CREATE		1
#define RCFID_VALIDATE_DRIVER	(RCFID_FENECS_CREATE + 1)
#define RCFID_FENECS_FOPEN		(RCFID_VALIDATE_DRIVER + 1)
#define RCFID_FENECS_OPEN		(RCFID_FENECS_FOPEN + 1)
#define RCFID_FENECS_IOCTL		(RCFID_FENECS_OPEN + 1)
#define RCFID_FENECS_READ		(RCFID_FENECS_IOCTL + 1)
#define RCFID_FENECS_WRITE		(RCFID_FENECS_READ + 1)
#define RCFID_FENECS_SERIALIZE_BUFFER		(RCFID_FENECS_WRITE + 1)
#define RCFID_FENECS_SERIALIZE_FILE		(RCFID_FENECS_SERIALIZE_BUFFER + 1)
#define RCFID_ENDFENECS			(RCFID_FENECS_SERIALIZE_FILE + 1)
			   /**
				*  MPIA
				*/
#define	RCFID_MPIGROW			1
#define RCFID_MPISETBITVALUE	(RCFID_MPIGROW + 1)
#define RCFID_MPICOPY			(RCFID_MPISETBITVALUE + 1)
#define RCFID_MPISETVALUE		(RCFID_MPICOPY + 1)
#define RCFID_MPIRAND			(RCFID_MPISETVALUE + 1)
#define RCFID_MPIRANDRANGE		(RCFID_MPIRAND + 1)
#define RCFID_MPICHECKIFPRIME	(RCFID_MPIRANDRANGE + 1)
#define RCFID_MPIIMPORT			(RCFID_MPICHECKIFPRIME + 1)
#define RCFID_MPIEXPORT			(RCFID_MPIIMPORT + 1)
#define RCFID_MPIADD			(RCFID_MPIEXPORT + 1)
#define RCFID_MPIADDINT			(RCFID_MPIADD + 1)
#define RCFID_MPISUB			(RCFID_MPIADDINT + 1)
#define RCFID_MPISUBINT			(RCFID_MPISUB + 1)
#define RCFID_MPIADDABS			(RCFID_MPISUBINT + 1)
#define RCFID_SUBABS			(RCFID_MPIADDABS + 1)
#define RCFID_MPISHIFTLEFT		(RCFID_SUBABS + 1)
#define RCFID_MPISHIFTRIGHT		(RCFID_MPISHIFTLEFT + 1)
#define RCFID_MPIMUL			(RCFID_MPISHIFTRIGHT + 1)
#define RCFID_MPIMULINT			(RCFID_MPIMUL + 1)
#define RCFID_MPIDIV			(RCFID_MPIMULINT + 1)
#define RCFID_MPIDIVINT			(RCFID_MPIDIV + 1)
#define RCFID_MPIMOD			(RCFID_MPIDIVINT + 1)
#define RCFID_MPIMODINT			(RCFID_MPIMOD + 1)
#define RCFID_MPIADDMOD			(RCFID_MPIMODINT + 1)
#define RCFID_MPISUBMOD			(RCFID_MPIADDMOD + 1)
#define RCFID_MPIMULMOD			(RCFID_MPISUBMOD + 1)
#define RCFID_MPIINVMOD			(RCFID_MPIMULMOD + 1)
#define RCFID_MPIEXPMOD			(RCFID_MPIINVMOD + 1)
#define RCFID_MPIMONTGOMERYMUL	(RCFID_MPIEXPMOD + 1)
#define RCFID_MPIMILLER			(RCFID_MPIMONTGOMERYMUL + 1)
#define RCFID_ENDMPIA			(RCFID_MPIMILLER + 1)
				/**
				 *  RSA
				 */
#define RCFID_GENERATERSAKEY	1
#define RCFID_RSAENCRYPT		(RCFID_GENERATERSAKEY + 1)
#define RCFID_RSADECRYPT		(RCFID_RSAENCRYPT + 1)
#define RCFID_RSAGETKEYPAIR		(RCFID_RSADECRYPT + 1)
#define RCFID_ENDRSA			(RCFID_RSAGETKEYPAIR + 1)

				 /**
				  *  Value return code
				  */
#define	FENECS_TYPE					1
#define FENECS_MSGLEN				2
#define FENECS_MSGHASH				3
#define FENECS_DATALEN				4
#define FENECS_DATAHASH				5
#define FILE_HANDLE					6
#define FENECS_PARAMETERS			7
#define FENECS_DRIVER				8
#define FENECS_FBB					9
#define FENECS_CRC					10
#define FENECS_PADDING				11

				  /**
				   *  IOCTL DEVICE DRIVERS
				   */
#define RCDD_CREATE		1
#define RCDD_OPEN		2
#define RCDD_IOCTL		3
#define RCDD_READ		4
#define RCDD_WRITE		5
#define RCDD_CLOSE		6

				   /**
					*  FileSystem
					*/
#define RCFID_FSYSREFRESHFILEINFO	1
#define RCFID_FSYSSETREADWRITE		(RCFID_FSYSREFRESHFILEINFO + 1)
#define RCFID_FSYSSETREADONLY		(RCFID_FSYSSETREADWRITE + 1)
#define RCFID_FSYSSETPROTECTED		(RCFID_FSYSSETREADONLY + 1)
#define RCFID_FSYSSETPRIVATE		(RCFID_FSYSSETPROTECTED + 1)
#define RCFID_FSYSCOPYTO			(RCFID_FSYSSETPRIVATE + 1)
#define RCFID_FSYSDELETE			(RCFID_FSYSCOPYTO + 1)
#define RCFID_FSYSSAFEBACKUP		(RCFID_FSYSDELETE + 1)
#define RCFID_FSYSREADALL			(RCFID_FSYSSAFEBACKUP + 1)
#define RCFID_FSYSWRITEALL			(RCFID_FSYSREADALL + 1)
#define RCFID_FSYSGETPARENTPATH		(RCFID_FSYSWRITEALL + 1)
#define RCFID_FSYSCREATESUBDIR		(RCFID_FSYSGETPARENTPATH + 1)
#define RCFID_FSYSGETFILES			(RCFID_FSYSCREATESUBDIR + 1)
#define RCFID_ENDFILESYSTEMINFO		(RCFID_FSYSGETFILES + 1)

					/**
					 *  Reactive Threads & semaphores
					 */
#define RCFID_SEMCREATE			1
#define RCFID_SEMCLOSE			(RCFID_SEMCREATE + 1)
#define RCFID_SEMWAIT			(RCFID_SEMCLOSE + 1)
#define RCFID_SEMRELEASE		(RCFID_SEMWAIT + 1)
#define RCFID_SEMVALUE			(RCFID_SEMRELEASE + 1)
#define	RCFID_THREADCREATE		(RCFID_SEMVALUE +1)
#define RCFID_THREADCLOSE		(RCFID_THREADCREATE + 1)
#define RCFID_JOINTHREAD		(RCFID_THREADCLOSE + 1)
#define RCFID_THREADPRIORITY	(RCFID_JOINTHREAD + 1)
#define RCFID_SLEEP				(RCFID_THREADPRIORITY + 1)
#define RCFID_ENDREACTS			(RCFID_SLEEP + 1)

					 /**
					  *  Buffered file
					  */
#define RCFID_BFCREATE			1
#define RCFID_BFCLOSE			(RCFID_BFCREATE + 1)
#define RCFID_BFXTEND			(RCFID_BFCLOSE + 1)
#define RCFID_BFFLUSH			(RCFID_BFXTEND + 1)
#define RCFID_BFWRITEL			(RCFID_BFFLUSH + 1)
#define RCFID_BFREAD			(RCFID_BFWRITEL + 1)
#define	RCFID_ENDBF

					  /**
					   *  Secure Network Interconnection
					   */

					   /**
						*  Modules: SNI and layers
						*/
#define RCFID_CLOSESOCKET		(1)
#define RCFID_CREATE_SOCKET		(RCFID_CLOSESOCKET + 1)
#define RCFID_SETSOCKOPT		(RCFID_CREATE_SOCKET + 1)
#define RCFID_LISTEN			(RCFID_SETSOCKOPT + 1)
#define RCFID_OPENSERVICE		(RCFID_LISTEN + 1)
#define RCFID_BIND_SOCKET		(RCFID_OPENSERVICE + 1)
#define RCFID_CLOSESERVICE		(RCFID_BIND_SOCKET + 1)
#define RCFID_SNI_IOCTL			(RCFID_CLOSESERVICE + 1)
#define RCFID_REQUEST			(RCFID_SNI_IOCTL + 1)
#define RCFID_INDICATE			(RCFID_REQUEST + 1)
#define RCFID_CONFIRM			(RCFID_INDICATE + 1)
#define RCFID_RESPONSE			(RCFID_CONFIRM + 1)
#define RCFID_ENDSNI			(RCFID_RESPONSE + 1)

						/**
						 *  Module: SLN Protocol
						 */
#define RCFID_SLN_CREATECCO		(1)
#define RCFID_SLN_CREATECLT_CCO	(RCFID_SLN_CREATECCO + 1)
#define RCFID_ENCODE_A			(RCFID_SLN_CREATECLT_CCO + 1)
#define RCFID_DECODE_A			(RCFID_ENCODE_A + 1)
#define RCFID_ENCODE_P			(RCFID_DECODE_A + 1)
#define RCFID_DECODE_P			(RCFID_ENCODE_P + 1)
#define RCFID_DATETIME_P		(RCFID_DECODE_P + 1)
#define RCFID_ENCODE_AU			(RCFID_DATETIME_P + 1)
#define RCFID_DECODE_AU			(RCFID_ENCODE_AU + 1)
#define RCFID_ENCODE_S			(RCFID_DECODE_AU + 1)
#define RCFID_DECODE_S			(RCFID_ENCODE_S + 1)
#define RCFID_ENCODE_SH			(RCFID_DECODE_S + 1)
#define RCFID_DECODE_SH			(RCFID_ENCODE_SH + 1)
#define RCFID_OPEN_SLN_SERVICE	(RCFID_DECODE_SH + 1)
#define RCFID_CLOSE_SLN_SERVICE	(RCFID_OPEN_SLN_SERVICE + 1)
#define RCFID_SLN_REQUEST		(RCFID_CLOSE_SLN_SERVICE + 1)
#define RCFID_SLN_INDICATE		(RCFID_SLN_REQUEST + 1)
#define RCFID_SLN_CONFIRM		(RCFID_SLN_INDICATE + 1)
#define RCFID_SLN_RESPONSE		(RCFID_SLN_CONFIRM + 1)
#define RCFID_ENDSLN			(RCFID_SLN_RESPONSE + 1)

						 /**
						  *  Module: FIX Protocol
						  */
#define RCFID_ENDFIX			(0 + 1)

#ifdef RC_FAILURE
#	undef RC_FAILURE
#endif
#define RC_FAILURE( a ) (((uint64_t)(a) & 0xC000000000000000ULL) == 0xC000000000000000ULL )

#ifdef RC_WARNING
#	undef RC_WARNING
#endif
#define RC_WARNING( a ) (((uint64_t)(a) & 0x8000000000000000ULL) == 0x8000000000000000ULL )

#ifdef RC_SUCCESS
#	undef RC_SUCCESS
#endif
#define RC_SUCCESS( a ) (((uint64_t)(a) & 0x8000000000000000ULL) == 0x0000000000000000ULL )

#ifdef RC_FCT
#	undef RC_FCT
#endif
#define RC_FCT( a ) ((uint16_t)(((uint64_t)(a) >> 32) & 0x3FFULL))


						  /**
						   *  THE ERROR CODE Format 32 bits byte 1 + byte 2: system error type byte 3: Syscore error number byte 4:
						   *  SysCore and SLN error code specific argument is NULL or the pointer is invalid
						   */
#define INVALID_DATAPTR_ERR		0x80100000
#define INVALID_HANDLE_ERR		0x80200000
#define INVALID_BUFFERPTR_ERR	0x80300000
#define INVALID_SOURCE_ERR		0x80400000
#define INVALID_TARGET_ERR		0x80500000
#define INVALID_ARGUMENT		0x80600000
#define INVALID_OBJECT			0x80700000

						   /**
							*  provided argument is ill construct
							*/
#define INVALID_FILENAME_ERR	0x81100000
#define INVALID_INPUT_FORMAT	0x81200000
#define INVALID_DATA_FORMAT		0x81300000

							/**
							 *  parameter error
							 */
#define INVALID_LENGTH_ERR		0x82100000
#define PARAMETER_OVERFLOW		0x82200000
#define PATH_TOO_LONG_ERR		0x82300000
#define PARAMETER_UNDERFLOW_ERR	0x82400000
#define PARAMETER_NOT_FOUND		0x82500000

							 /**
							  *  Generally a warning indicating the data prevent any further processing.
							  */
#define NOTHING_TO_DO			0x83100000
#define UNABLE_TO_PROCEED_ERR	0x83200000
#define INTERNAL_ERROR			0x83300000

							  /**
							   *  Network error
							   */
#define NOT_CONNECTED			0x84100000
#define TIMED_OUT				0x84200000
#define INVALID_VERSION			0x84300000
#define INVALID_SEQUENCE		0x84400000
#define INVALID_CONTEXT			0x84500000
#define INVALID_CHECKSUM		0x84600000
#define INVALID_SIGNATURE		0x84700000
#define DISCONNECTING			0x84800000

							   /**
								*  Global failure either on the OS function or the module itself
								*/
#define CLIB_FAILURE_ERR		0x85000000
#define OS_MEMORY_ERR			0x85180000
#define ACCESS_DENIED			0x85290000
#define OS_FAILURE_ERR			0x85300000
#define FCT_FAILED				0x85400000
#define NET_FAILURE_ERR			0x85500000

#ifdef _WIN32
#	include <windows.h>
#	define TLS __declspec(thread)
#else
#	include <pthread.h>
#	define TLS __thread
#endif

#ifdef __cplusplus
extern "C" {
#endif

	/**
	 *	\brief	create a return code over 64 bits
	 *	\param	type type of return code: success, error, warning, info
	 * \param	library	identifier of the library
	 * \param	module	source file identifier
	 * \param	fct	function identifier
	 * \param	value 32 bits value to return information
	 */
	static inline RC_HANDLE return_code( const uint8_t type , const uint16_t library , const uint16_t module , const uint16_t fct , const uint32_t value )
	{
		struct _RC_HANDLE_
		{
			uint64_t _value : 32;	/**<	Value of the return code	*/
			uint64_t _fct_id : 10;	/**<	Each module can host function IDs 0..1023	*/
			uint64_t _module : 10;	/**< 	date_time = 1, etc... (module IDs 0..1023 per library)	*/
			uint64_t _library : 10;	/**<	XC, CRYPT, ECI, SNI, ... (library IDs 0..1023)	*/
			uint64_t _type : 2;		/**<	Error = 3, Warning = 2, Info = 1, Success = 0. Converted to an int64_t, a negative value is an error 	*/
		};
		union
		{
			struct _RC_HANDLE_ src;
			RC_HANDLE	_code;
		} rc = { 0 };
		rc.src._type = type & 0x3;
		rc.src._library = library & 0x3ff;
		rc.src._module = module & 0x3ff;
		rc.src._fct_id = fct & 0x3ff;
		rc.src._value = value;
		return rc._code;
	}
	/**
	 *	\brief	access the fucntion code of an error code
	 */
	static inline unsigned int rcfct( RC_HANDLE rc )
	{
		struct _RC_HANDLE_
		{
			uint64_t _value : 32;	/**<	Value of the return code	*/
			uint64_t _fct_id : 10;	/**<	Each module can host function IDs 0..1023	*/
			uint64_t _module : 10;	/**< 	date_time = 1, etc... (module IDs 0..1023 per library)	*/
			uint64_t _library : 10;	/**<	XC, CRYPT, ECI, SNI, ... (library IDs 0..1023)	*/
			uint64_t _type : 2;		/**<	Error = 3, Warning = 2, Info = 1, Success = 0. Converted to an int64_t, a negative value is an error 	*/
		};
		return (int)((struct _RC_HANDLE_ *)&rc)->_fct_id;
	}
	/**
	 *	\brief	access the value code of an error code
	 */
	static inline unsigned int rccode( RC_HANDLE rc )
	{
		struct _RC_HANDLE_
		{
			uint64_t _value : 32;	/**<	Value of the return code	*/
			uint64_t _fct_id : 10;	/**<	Each module can host function IDs 0..1023	*/
			uint64_t _module : 10;	/**< 	date_time = 1, etc... (module IDs 0..1023 per library)	*/
			uint64_t _library : 10;	/**<	XC, CRYPT, ECI, SNI, ... (library IDs 0..1023)	*/
			uint64_t _type : 2;		/**<	Error = 3, Warning = 2, Info = 1, Success = 0. Converted to an int64_t, a negative value is an error 	*/
		};
		return (int)((struct _RC_HANDLE_ *)&rc)->_value;
	}
#if defined( CRYPT_EXPORTS )
	/**
	 * \brief Convert a  return Code handler in a text in the buffer.
	 * \param rch	return code handle
	 * \param buffer	string buffer to copy the error text to
	 * \param bufLen	buffer dimension
	 * \return number of characters the error message requires.
	 */
	DECLARE size_t APICALL error_string( const RC_HANDLE rch , char *const RESTRICT buffer , const size_t bufLen );
	/**
	 *	\brief record a last error code.
	 * \param code	error code to remember; can be 0 to reset.
	 */
	DECLARE void APICALL set_last_return_code( RC_HANDLE code );
	/**
	 *	\brief	Retrieve the last error code and reset the stored code to SUCCESS
	 *	\return last error code
	 */
	DECLARE RC_HANDLE APICALL get_last_return_code( void );
	/**
	 * \brief push an error string in the error stack in a FIFO stack
	 * \param fmt format string
	 * \param ... arguments of the format string
	 */
	DECLARE void APICALL error_push( const char *const fmt , ... );
	/**
	 * \brief push a warning string in the error stack in a FIFO stack
	 * \param fmt format string
	 * \param ... arguments of the format string
	 */
	DECLARE void APICALL warning_push( const char *const fmt , ... );
	/**
	 * \brief fills the buffer with the oldest error in the stack - the message will be popped only if the whole message was copied in the buffer
	 * \param	buffer	buffer to receive the error message - if NULL, the message is popped or skipped.
	 * \param bufLen	buffer dimension
	 * \return the number of bytes the message require - 0 marks there is no more message in the stack
	 */
	DECLARE size_t APICALL error_pop( char *const RESTRICT buffer , const size_t bufLen );
	/**
	 * \brief fills the buffer with the oldest warning in the stack - the message will be popped only if the whole message was copied in the buffer
	 * \param	buffer	buffer to receive the warning message - if NULL, the message is popped or skipped.
	 * \param bufLen	buffer dimension
	 * \return the number of bytes the message require - 0 marks there is no more message in the stack
	 */
	DECLARE size_t APICALL warning_pop( char *const RESTRICT buffer , const size_t bufLen );
	/**
	 * \brief pops all messages until the stack is empty
	 */
	DECLARE void APICALL error_clear( void );
#endif

#ifdef __cplusplus
}
#endif

#endif // __RETURNCODE_H_INCLUDED__
