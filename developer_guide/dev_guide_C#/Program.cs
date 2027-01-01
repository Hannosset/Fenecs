using System;
using System.IO;
using System.Text;

class Program
{
	static void Main()
	{
		string passphrase = "CorrectHorseBatteryStaple!";
		string originalText = "Confidential payload for FENECS encryption.";

		try
		{
			// 1. Encrypt a UTF-8 string into a FENECS container
			byte[] plainBytes = Encoding.UTF8.GetBytes( originalText );
			byte[] encryptedContainer = Fenecs.Encrypt( plainBytes , passphrase , Fenecs.TYPE_FENECS );
			Console.WriteLine( $"Encrypted size: {encryptedContainer.Length} bytes" );

			// 2. Decrypt the container back to the original string
			byte[] decryptedBytes = Fenecs.Decrypt( encryptedContainer , passphrase );
			string restoredText = Encoding.UTF8.GetString( decryptedBytes );
			Console.WriteLine( $"Decrypted text: {restoredText}" );

			// 3. Save to a file and read it back
			string filePath = "secret.fnc";
			File.WriteAllBytes( filePath , encryptedContainer );

			byte[] fileContainer = File.ReadAllBytes( filePath );
			byte[] fileDecrypted = Fenecs.Decrypt( fileContainer , passphrase );
			Console.WriteLine( $"File decrypted OK: {Encoding.UTF8.GetString( fileDecrypted ) == originalText}" );

			// 4. Handling wrong password or tampered data
			try
			{
				Fenecs.Decrypt( encryptedContainer , "WrongPassword" );
			}
			catch( UnauthorizedAccessException ex )
			{
				Console.WriteLine( $"Expected auth failure: {ex.Message}" );
			}
		}
		catch( DllNotFoundException )
		{
			Console.WriteLine( "Error: fenecs.dll was not found next to the executable." );
		}
		catch( BadImageFormatException )
		{
			Console.WriteLine( "Error: Architecture mismatch (check x64 vs x86 build settings)." );
		}
		catch( Exception ex )
		{
			Console.WriteLine( $"Unexpected error: {ex.Message}" );
		}
	}
}
