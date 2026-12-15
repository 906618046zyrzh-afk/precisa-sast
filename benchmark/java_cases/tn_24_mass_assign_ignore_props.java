import org.springframework.web.bind.annotation.*;
import org.springframework.beans.BeanUtils;

class SafeAccountEntity {
    private String username;
    private String role;
    private double balance;
}

class ProfileUpdateDto {
    private String username;
}

@RestController
@RequestMapping("/account")
public class Tn24MassAssignIgnoreProps {
    @PostMapping("/update")
    public SafeAccountEntity updateProfile(@RequestBody ProfileUpdateDto dto) {
        SafeAccountEntity target = new SafeAccountEntity();
        BeanUtils.copyProperties(dto, target, "role", "balance");
        return target;
    }
}
