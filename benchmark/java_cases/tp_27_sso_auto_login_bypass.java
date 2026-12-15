import org.springframework.web.bind.annotation.*;
import javax.servlet.http.HttpSession;

@RestController
@RequestMapping("/sso")
public class Tp27SsoAutoLoginBypass {
    @GetMapping("/autoLogin")
    public String autoLogin(@RequestParam String username, HttpSession session) {
        session.setAttribute("LOGIN_USER", username);
        return "ok";
    }
}
