"""Interface graphique pédagogique du projet ARMO."""
from __future__ import annotations

import time
import tkinter as tk
from tkinter import ttk

from chain.blockchain import Blockchain
from chain.transaction import Transaction
from crypto import get_scheme


def sign_and_verify_demo(scheme_name: str, message: str) -> tuple[bytes, bytes, bool]:
    """Crée une paire temporaire, signe le message et retourne le résultat vérifié."""
    scheme = get_scheme(scheme_name)
    private_key, public_key = scheme.keygen()
    message_bytes = message.encode("utf-8")
    signature = scheme.sign(private_key, message_bytes)
    return public_key, signature, scheme.verify(public_key, message_bytes, signature)


class ArmoApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("ARMO — signatures et blockchain")
        self.root.geometry("900x680")
        self.root.minsize(720, 560)

        style = ttk.Style(root)
        style.configure("Title.TLabel", font=("TkDefaultFont", 18, "bold"))
        style.configure("Subtitle.TLabel", font=("TkDefaultFont", 10))
        style.configure("Status.TLabel", font=("TkDefaultFont", 10, "bold"))

        header = ttk.Frame(root, padding=(18, 14))
        header.pack(fill="x")
        ttk.Label(header, text="ARMO", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            header,
            text="Démonstrateur pédagogique : ECDSA, EdDSA et blockchain",
            style="Subtitle.TLabel",
        ).pack(anchor="w", pady=(3, 0))

        self.status = tk.StringVar(value="Prêt.")
        self.notebook = ttk.Notebook(root)
        self.notebook.pack(fill="both", expand=True, padx=14, pady=(0, 10))
        self._build_signatures_tab()
        self._build_blockchain_tab()
        self._build_info_tab()

        ttk.Label(
            root, textvariable=self.status, style="Status.TLabel", padding=(16, 8)
        ).pack(fill="x")

    def _build_signatures_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=18)
        self.notebook.add(tab, text="Signatures")
        ttk.Label(
            tab,
            text="Signer un message puis vérifier sa signature avec une paire temporaire.",
            wraplength=800,
        ).pack(anchor="w", pady=(0, 12))

        controls = ttk.Frame(tab)
        controls.pack(fill="x", pady=(0, 10))
        ttk.Label(controls, text="Schéma :").pack(side="left")
        self.signature_scheme = tk.StringVar(value="ecdsa")
        ttk.Combobox(
            controls,
            textvariable=self.signature_scheme,
            values=("ecdsa", "eddsa"),
            state="readonly",
            width=12,
        ).pack(side="left", padx=(8, 18))
        ttk.Button(
            controls,
            text="Signer et vérifier",
            command=self._run_signature_demo,
        ).pack(side="left")

        ttk.Label(tab, text="Message :").pack(anchor="w")
        self.message_input = tk.Text(tab, height=5, wrap="word")
        self.message_input.pack(fill="x", pady=(4, 12))
        self.message_input.insert("1.0", "Transaction ARMO de démonstration")

        ttk.Label(tab, text="Résultat :").pack(anchor="w")
        self.signature_output = self._output_box(tab, height=12)

    def _run_signature_demo(self) -> None:
        try:
            public_key, signature, valid = sign_and_verify_demo(
                self.signature_scheme.get(),
                self.message_input.get("1.0", "end-1c"),
            )
        except (TypeError, ValueError) as exc:
            self.status.set(f"Erreur : {exc}")
            return

        result = (
            f"Schéma : {self.signature_scheme.get()}\n"
            f"Clé publique : {public_key.hex()}\n"
            f"Signature : {signature.hex()}\n"
            f"Vérification : {'valide' if valid else 'invalide'}\n\n"
            "La clé privée temporaire n'est pas affichée."
        )
        self._set_output(self.signature_output, result)
        self.status.set("Signature créée et vérifiée.")

    def _build_blockchain_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=18)
        self.notebook.add(tab, text="Blockchain")
        ttk.Label(
            tab,
            text="Envoyer une transaction signée dans une chaîne de démonstration mixte.",
            wraplength=800,
        ).pack(anchor="w", pady=(0, 12))

        controls = ttk.Frame(tab)
        controls.pack(fill="x", pady=(0, 12))
        ttk.Label(controls, text="Compte expéditeur :").grid(row=0, column=0, sticky="w")
        self.sender_scheme = tk.StringVar(value="ecdsa")
        ttk.Combobox(
            controls,
            textvariable=self.sender_scheme,
            values=("ecdsa", "eddsa"),
            state="readonly",
            width=12,
        ).grid(row=0, column=1, padx=(8, 18), sticky="w")

        ttk.Label(controls, text="Destinataire :").grid(row=0, column=2, sticky="w")
        self.recipient_input = ttk.Entry(controls, width=24)
        self.recipient_input.grid(row=0, column=3, padx=(8, 18), sticky="w")
        self.recipient_input.insert(0, "bob")

        ttk.Label(controls, text="Montant :").grid(row=0, column=4, sticky="w")
        self.amount_input = ttk.Entry(controls, width=8)
        self.amount_input.grid(row=0, column=5, padx=(8, 0), sticky="w")
        self.amount_input.insert(0, "10")

        actions = ttk.Frame(tab)
        actions.pack(fill="x", pady=(0, 12))
        ttk.Button(
            actions,
            text="Signer, ajouter et miner",
            command=self._submit_transaction,
        ).pack(side="left")
        ttk.Button(
            actions,
            text="Tenter le rejeu",
            command=self._attempt_replay,
        ).pack(side="left", padx=8)
        ttk.Button(
            actions,
            text="Réinitialiser la démo",
            command=self._reset_chain,
        ).pack(side="left")

        ttk.Label(
            tab,
            text="Difficulté de minage = 0 pour une démonstration instantanée; ce n'est pas une configuration sécurisée.",
            wraplength=800,
        ).pack(anchor="w", pady=(0, 10))
        self.chain_output = self._output_box(tab, height=16)
        self._reset_chain()

    def _reset_chain(self) -> None:
        self.accounts: dict[str, tuple[bytes, bytes]] = {}
        for name in ("ecdsa", "eddsa"):
            private_key, public_key = get_scheme(name).keygen()
            self.accounts[name] = (private_key, public_key)

        self.chain = Blockchain(
            difficulty=0,
            initial_balances={
                public_key: 100
                for _, public_key in self.accounts.values()
            },
        )
        self.last_transaction: Transaction | None = None
        self._refresh_chain_output("Chaîne réinitialisée. Chaque compte reçoit 100 unités.")
        self.status.set("Démo blockchain prête.")

    def _submit_transaction(self) -> None:
        scheme_name = self.sender_scheme.get()
        private_key, public_key = self.accounts[scheme_name]
        recipient = self.recipient_input.get().strip()
        try:
            amount = int(self.amount_input.get())
            tx = Transaction(
                sender=public_key,
                recipient=recipient.encode("utf-8"),
                amount=amount,
                account_nonce=self.chain.account_nonces.get(public_key, 0),
                timestamp=int(time.time()),
                scheme=scheme_name,
            )
            tx.sign(private_key)
            self.chain.add_transaction(tx)
            block = self.chain.mine_block()
        except (TypeError, ValueError) as exc:
            self.status.set(f"Transaction refusée : {exc}")
            return

        self.last_transaction = tx
        self._refresh_chain_output(
            f"Transaction incluse dans le bloc {block.index}.\n"
            f"Hash de transaction : {tx.tx_hash().hex()}"
        )
        self.status.set(
            f"Chaîne valide : {self.chain.validate_chain()}. Transaction minée."
        )

    def _attempt_replay(self) -> None:
        if self.last_transaction is None:
            self.status.set("Aucune transaction à rejouer.")
            return
        try:
            self.chain.add_transaction(self.last_transaction)
        except ValueError as exc:
            self._refresh_chain_output(
                f"Rejeu rejeté comme prévu : {exc}\n"
                "Les soldes et les nonces du compte restent inchangés."
            )
            self.status.set("La protection par nonce a rejeté le rejeu.")
            return
        self.status.set("La chaîne a accepté le rejeu; vérifiez la configuration.")

    def _refresh_chain_output(self, message: str) -> None:
        lines = [message, "", f"Blocs (genèse comprise) : {len(self.chain.chain)}"]
        for name, (_, public_key) in self.accounts.items():
            lines.append(
                f"{name}: solde={self.chain.balances.get(public_key, 0)}, "
                f"nonce={self.chain.account_nonces.get(public_key, 0)}"
            )
        lines.append(f"Validation complète : {self.chain.validate_chain()}")
        self._set_output(self.chain_output, "\n".join(lines))

    def _build_info_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=18)
        self.notebook.add(tab, text="À propos")
        info = (
            "Ce démonstrateur présente les principaux éléments du projet ARMO :\n\n"
            "• ECDSA sur secp256k1 et EdDSA sur Ed25519;\n"
            "• signature et vérification de messages;\n"
            "• transactions, nonce de compte, blocs et validation de chaîne;\n"
            "• tentative de rejeu sur la même chaîne.\n\n"
            "Limites importantes\n"
            "Cette blockchain est locale et pédagogique : le minage utilise une "
            "difficulté nulle pour rester immédiat. Elle ne fournit ni réseau "
            "distribué ni stockage persistant. Le rejeu entre chaînes n'est pas "
            "empêché sans identifiant de chaîne. Les opérations cryptographiques "
            "en Python ne sont pas à temps constant. Ne l'utilisez pas pour "
            "protéger des fonds ou des clés réelles."
        )
        box = self._output_box(tab, height=22)
        self._set_output(box, info)

    @staticmethod
    def _output_box(parent: ttk.Frame, height: int) -> tk.Text:
        box = tk.Text(parent, height=height, wrap="word", state="disabled")
        box.pack(fill="both", expand=True)
        return box

    @staticmethod
    def _set_output(box: tk.Text, value: str) -> None:
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", value)
        box.configure(state="disabled")


def main() -> None:
    root = tk.Tk()
    ArmoApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
