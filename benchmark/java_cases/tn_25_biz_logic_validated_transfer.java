import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/wallet")
public class Tn25BizLogicValidatedTransfer {
    private WalletService walletService;

    @PostMapping("/transfer")
    public String transfer(@RequestParam double amount, @RequestParam String toAccount) {
        if (amount <= 0) {
            throw new IllegalArgumentException("amount must be positive");
        }
        walletService.deduct(toAccount, amount);
        return "ok";
    }
}
