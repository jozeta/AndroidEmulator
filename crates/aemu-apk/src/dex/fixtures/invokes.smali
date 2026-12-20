.method public static calls(Ljava/lang/invoke/MethodHandle;)V
    .locals 5

    invoke-static/range {v0 .. v2}, Lcom/example/C;->three(III)V

    invoke-custom {v0}, call_site_0("apply", (I)V, 0x7)@Lcom/example/Boot;->bs(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;I)Ljava/lang/invoke/CallSite;

    invoke-polymorphic {p0, v0}, Ljava/lang/invoke/MethodHandle;->invoke([Ljava/lang/Object;)Ljava/lang/Object;, (I)V

    invoke-polymorphic/range {p0 .. p0}, Ljava/lang/invoke/MethodHandle;->invoke([Ljava/lang/Object;)Ljava/lang/Object;, (I)V

    invoke-custom/range {v1 .. v2}, call_site_0("apply", (I)V, 0x7)@Lcom/example/Boot;->bs(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;I)Ljava/lang/invoke/CallSite;

    const-method-handle v0, invoke-static@Lcom/example/C;->three(III)V

    const-method-type v0, (I)V

    return-void
.end method
