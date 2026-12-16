	.machine power8
	.abiversion 2
	.text
	.globl	cond_ctr
	.type	cond_ctr,@function
cond_ctr:
	cmpdi	3,0
	mtctr	4
	bnectr			# conditional indirect branch through CTR
	li	3,1
	blr
	.size	cond_ctr,.-cond_ctr
	.globl	cond_lr
	.type	cond_lr,@function
cond_lr:
	cmpdi	3,0
	beqlr			# conditional return through LR
	li	3,2
	blr
	.size	cond_lr,.-cond_lr
	.globl	uncond_ctr
	.type	uncond_ctr,@function
uncond_ctr:
	mtctr	4
	bctr			# unconditional indirect branch (reference)
	.size	uncond_ctr,.-uncond_ctr
