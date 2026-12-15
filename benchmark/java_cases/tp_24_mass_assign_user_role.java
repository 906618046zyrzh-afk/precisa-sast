import org.springframework.web.bind.annotation.*;

@Entity
class AccountEntity {
    private String username;
    private String role;
    private double balance;
}

@RestController
@RequestMapping("/account")
public class Tp24MassAssignUserRole {
    private AccountRepository accountRepo;

    @PostMapping("/update")
    public Object updateProfile(@RequestBody AccountEntity req) {
        return accountRepo.save(req);
    }
}
