package emanondev.itemedit.command.itemedit;

import emanondev.itemedit.aliases.Aliases;
import emanondev.itemedit.command.ItemEditCommand;
import emanondev.itemedit.command.SubCmd;
import emanondev.itemedit.utility.CompleteUtility;
import emanondev.itemedit.utility.IntParser;
import emanondev.itemedit.utility.ItemBuilder;
import org.bukkit.command.CommandSender;
import org.bukkit.enchantments.Enchantment;
import org.bukkit.entity.Player;
import org.jetbrains.annotations.NotNull;

import java.util.List;
import java.util.stream.IntStream;
import java.util.stream.Stream;

public class Enchant extends SubCmd {
    public Enchant(ItemEditCommand cmd) {
        super("enchant", cmd, true, true);
    }

    @Override
    public void onCommand(@NotNull CommandSender sender, @NotNull String alias, String[] args) {
        Player p = (Player) sender;
        ItemBuilder item = new ItemBuilder(this.getItemInMainHand(p));
        if (args.length != 2 && args.length != 3) {
            onFail(p, alias);
            return;
        }
        int lv = 1;
        boolean all = args[1].equalsIgnoreCase("*");
        Enchantment ench = null;
        if (!all) {
            ench = Aliases.ENCHANT.convertAlias(args[1]);
            if (ench == null) {
                onWrongAlias(p, Aliases.ENCHANT);
                onFail(p, alias);
                return;
            }
        }
        try {
            if (args.length == 3) {
                IntParser parsedLv = new IntParser(args[2]);
                if (!parsedLv.isNumberMin(0)) {
                    onFail(p, alias);
                    return;
                }
                lv = parsedLv.getValue();
            }
            if (lv == 0) {
                if (all) {
                    for (Enchantment e : Aliases.ENCHANT.getValues()) {
                        item.removeEnchantment(e);
                    }
                    item.build();
                    sendFeedback(p, "feedback-removed-all");
                } else {
                    item.removeEnchantment(ench).build();
                    sendFeedback(p, "feedback-removed", "%enchant%", args[1]);
                }
            } else {
                if (all) {
                    for (Enchantment e : Aliases.ENCHANT.getValues()) {
                        int level = lv;
                        if (!p.hasPermission(this.getPermission() + ".bypass_max_level")) {
                            level = Math.min(e.getMaxLevel(), level);
                        }
                        item.setEnchantment(e, level);
                    }
                    item.build();
                    sendFeedback(p, "feedback-applied-all", "%lv%", String.valueOf(lv));
                } else {
                    if (!p.hasPermission(this.getPermission() + ".bypass_max_level")) {
                        lv = Math.min(ench.getMaxLevel(), lv);
                    }
                    item.setEnchantment(ench, lv).build();
                    onSuccess(p, "%enchant%", args[1], "%lv%", String.valueOf(lv));
                }
            }
            updateView(p);
        } catch (Exception e) {
            onFail(p, alias);
        }
    }

    @Override
    public List<String> onComplete(@NotNull CommandSender sender, String[] args) {
        return switch (args.length) {
            case 2 -> CompleteUtility.complete(args[1],
                    Stream.concat(Aliases.ENCHANT.getAliases().stream(), Stream.of("*")).toList());
            case 3 -> {
                if (args[1].equalsIgnoreCase("*")) {
                    // level is a free-typed number
                    yield List.of();
                }
                Enchantment ench = Aliases.ENCHANT.convertAlias(args[1]);
                yield ench == null ? List.of() : IntStream.rangeClosed(0, ench.getMaxLevel())
                        .mapToObj(String::valueOf).toList();
            }
            default -> List.of();
        };
    }

}
