import java.net.*; 
import java.io.*; 
 
public class TCPS 
{ 
    public static void main(String[] args) throws Exception 
    { 

        ServerSocket sersock = new ServerSocket(4000); 
        System.out.println("Server ready for connection..."); 

        Socket sock = sersock.accept(); 
        System.out.println("Client connected. Waiting for filename..."); 
 
        BufferedReader fileRead = new BufferedReader( 
                new InputStreamReader(sock.getInputStream())); 
        String fname = fileRead.readLine(); 
        
        BufferedReader contentRead = null; 
        OutputStream ostream = sock.getOutputStream(); 
        PrintWriter pwrite = new PrintWriter(ostream, true); 
 
        try { 
            contentRead = new BufferedReader(new FileReader(fname)); 
            String str; 

            while ((str = contentRead.readLine()) != null) { 
                pwrite.println(str); 
            } 
        } 
        catch (FileNotFoundException e) { 
            pwrite.println("Error: File Not Found!"); 
        } 
 
        pwrite.close(); 
        fileRead.close(); 
        if (contentRead != null) contentRead.close(); 
        sock.close(); 
        sersock.close(); 
    } 
}
