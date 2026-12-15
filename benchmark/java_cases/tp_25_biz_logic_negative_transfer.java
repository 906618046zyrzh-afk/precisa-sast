import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/wallet")
public class Tp25BizLogicNegativeTransfer {
    private WalletService walletService;

    @PostMapping("/transfer")
    public String transfer(@RequestParam double amount, @RequestParam String toAccount) {
        walletService.deduct(toAccount, amount);
        return "ok";
    }
}
