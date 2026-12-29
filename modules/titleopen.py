"""Startup banner for sweep-soc (rebranded from Sooty's TitleOpen)."""

BANNERS = [
    r"""
   ____  _       ___ __  __ ____    ____  ___  ____ 
  / ___)| |     / _ \  \/  / ___|  / ___)/ _ \|  _ \
  \___ \| |    | | | |\  /| |  _   \___ \| | | | |_) |
   ___) | |___| |_| |/  \| |_| |   ___) | |_| |  __/ 
  |____/|_____|\___//_/\_\____|  |____/ \___/|_|    
                                                    
                          by Hilmand
""",
    r"""
   _____ _       _ ___ ____    ____  ___  ____ 
  / ____| |     | |_ _|  _ \  / ___)/ _ \|  _ \
 | (___ | | ___ | || || |_) | \___ \| | | | |_) |
  \___ \| |/ _ \| || ||  __/   ___) | |_| |  __/ 
  ____) |_|  __/ |_| |_|_|     |____/ \___/|_|    
 |_____/ \____/ |_|_|_|_|_|
                          by Hilmand
""",
]


def show_banner() -> None:
    import random

    print(random.choice(BANNERS))
    print(" The SOC Analyst's all-in-one tool to automate and speed up workflow ")
