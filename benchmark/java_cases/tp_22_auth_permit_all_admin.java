import org.springframework.web.bind.annotation.*;
import javax.annotation.security.PermitAll;

@RestController
@RequestMapping("/admin")
public class Tp22AuthPermitAllAdmin {
    @PermitAll
    @DeleteMapping("/users/{id}")
    public String deleteUser(@PathVariable long id) {
        return "deleted " + id;
    }
}
