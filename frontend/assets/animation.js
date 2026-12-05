// Scroll Animation & Mouse Motion Effects
document.addEventListener("DOMContentLoaded", () => {
    
    // ১. স্ক্রল করলে ব্যাকগ্রাউন্ড কালার স্মুথলি পরিবর্তন হবে
    window.addEventListener("scroll", () => {
        const scrollY = window.scrollY;
        // স্ক্রল এরিয়ার ওপর ভিত্তি করে ব্যাকগ্রাউন্ডের হিউ (Hue) পরিবর্তন হবে
        const hue = 180 + (scrollY * 0.05); 
        document.body.style.backgroundColor = `hsl(${hue}, 50%, 5%)`;
    });

    // ২. মাউস মুভ করলে গ্লো এফেক্ট (Parallax)
    const glow = document.createElement("div");
    glow.style.cssText = `
        position: fixed; top: 0; left: 0; width: 100vw; height: 100vh;
        pointer-events: none; z-index: -1;
        background: radial-gradient(circle at 50% 50%, rgba(0,245,155,0.08), transparent 40%);
        transition: background 0.2s ease-out;
    `;
    document.body.appendChild(glow);

    document.addEventListener("mousemove", (e) => {
        const x = (e.clientX / window.innerWidth) * 100;
        const y = (e.clientY / window.innerHeight) * 100;
        glow.style.background = `radial-gradient(circle at ${x}% ${y}%, rgba(36,216,255,0.12), transparent 40%)`;
    });

    // ৩. স্ক্রল করলে কার্ডগুলো ফেড-ইন (Fade-in) হবে (Intersection Observer)
    const observerOptions = {
        threshold: 0.1,
        rootMargin: "0px 0px -50px 0px"
    };

    const observer = new IntersectionObserver((entries) => {
        entries.forEach(entry => {
            if (entry.isIntersecting) {
                entry.target.classList.add("animate-in");
                observer.unobserve(entry.target);
            }
        });
    }, observerOptions);

    document.querySelectorAll(".intel-card, .solution-grid article, .section-title, .report-card, .feature-row").forEach(el => {
        el.classList.add("scroll-animate");
        observer.observe(el);
    });

    // ৪. কার্ডে মাউস নিলে ৩ডি টিল্ট এফেক্ট
    document.querySelectorAll(".intel-card, .solution-grid article").forEach(card => {
        card.addEventListener("mousemove", (e) => {
            const rect = card.getBoundingClientRect();
            const x = e.clientX - rect.left;
            const y = e.clientY - rect.top;
            
            const centerX = rect.width / 2;
            const centerY = rect.height / 2;
            
            const rotateX = (y - centerY) / 10;
            const rotateY = (centerX - x) / 10;

            card.style.transform = `perspective(1000px) rotateX(${rotateX}deg) rotateY(${rotateY}deg) scale3d(1.02, 1.02, 1.02)`;
        });

        card.addEventListener("mouseleave", () => {
            card.style.transform = `perspective(1000px) rotateX(0) rotateY(0) scale3d(1, 1, 1)`;
        });
    });
});