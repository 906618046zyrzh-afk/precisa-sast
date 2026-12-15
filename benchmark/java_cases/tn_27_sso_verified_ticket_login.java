import org.springframework.web.bind.annotation.*;
import javax.servlet.http.HttpSession;

@RestController
@RequestMapping("/sso")
public class Tn27SsoVerifiedTicket {
    private IdpClient idpClient;

    @GetMapping("/autoLogin")
    public String autoLogin(@RequestParam String ticket, HttpSession session) {
        String verifiedUser = idpClient.validateTicket(ticket);
        if (verifiedUser == null) {
            throw new SecurityException("invalid ticket");
        }
        session.setAttribute("LOGIN_USER", verifiedUser);
        return "ok";
    }
}
