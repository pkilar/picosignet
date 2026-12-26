//! Host stand-in for the parts of embassy-rp that usb.rs names, with a scripted
//! USB controller behind `usb::Driver`.
// The peripheral types keep embassy-rp's names.
#![allow(non_camel_case_types)]
use std::cell::RefCell;
use std::collections::VecDeque;

pub mod host {
    use super::*;
    use embassy_usb_driver::Event;
    #[derive(Default)]
    pub struct Host {
        pub now_us: u64,
        pub bus_events: VecDeque<Event>,
        pub setups: VecDeque<[u8; 8]>,
        pub setup_ready_us: u64,
        /// Host OUT queue; the front packet is the one in the device's buffer.
        pub out: VecDeque<Vec<u8>>,
        pub in_armed: Option<Vec<u8>>,
        /// Length of every IN packet the host took.
        pub in_lens: Vec<usize>,
        pub rx: Vec<u8>,
        pub reading: bool,
        pub enabled: bool,
        pub led: Vec<String>,
        pub entropy_calls: usize,
        pub rom_reboots: usize,
        /// Runs once when the next request is about to be processed.
        pub on_request: Option<Box<dyn FnOnce()>>,
    }
    thread_local!(static HOST: RefCell<Host> = RefCell::new(Host::default()));
    pub fn with<R>(f: impl FnOnce(&mut Host) -> R) -> R {
        HOST.with(|h| f(&mut h.borrow_mut()))
    }
}

#[macro_export]
macro_rules! bind_interrupts {
    (struct $n:ident { $($t:tt)* }) => {
        #[derive(Clone, Copy)]
        struct $n;
    };
}

pub mod peripherals {
    pub struct PIO0;
    pub struct TRNG;
    pub struct USB;
    pub struct FLASH;
    pub struct PIN_15;
    pub struct PIN_16;
    pub struct PIN_22;
    pub struct DMA_CH0;
}
#[allow(non_snake_case)]
pub struct Peripherals {
    pub PIN_15: peripherals::PIN_15,
    pub PIN_16: peripherals::PIN_16,
    pub PIN_22: peripherals::PIN_22,
    pub DMA_CH0: peripherals::DMA_CH0,
    pub USB: peripherals::USB,
    pub PIO0: peripherals::PIO0,
    pub TRNG: peripherals::TRNG,
    pub FLASH: peripherals::FLASH,
}
pub mod gpio {
    pub enum Pull { Up }
    pub struct Input;
    impl Input {
        pub fn new<T>(_p: T, _pull: Pull) -> Self { Input }
        pub fn is_low(&self) -> bool { false }
    }
}
pub mod pio {
    pub struct InterruptHandler<T>(std::marker::PhantomData<T>);
    pub struct Common;
    pub struct Sm;
    pub struct Pio {
        pub common: Common,
        pub sm0: Sm,
        pub rest: (),
    }
    impl Pio {
        pub fn new<P, I>(_p: P, _i: I) -> Self { Pio { common: Common, sm0: Sm, rest: () } }
    }
}
pub mod pio_programs {
    pub mod ws2812 {
        pub struct PioWs2812Program;
        impl PioWs2812Program {
            pub fn new<C>(_c: &mut C) -> Self { PioWs2812Program }
        }
        pub struct PioWs2812;
        impl PioWs2812 {
            pub fn new<C, S, D, P>(_c: &mut C, _s: S, _d: D, _p: P, _prog: &PioWs2812Program) -> Self { PioWs2812 }
        }
    }
}
pub mod trng {
    pub struct InterruptHandler<T>(std::marker::PhantomData<T>);
    pub struct Trng;
    impl Trng {
        pub fn new<P, I, C>(_p: P, _i: I, _c: C) -> Self { Trng }
    }
}
pub mod otp {
    pub fn get_chipid() -> Result<u64, ()> { Ok(0x0102_0304_0506_0708) }
}
pub mod rom_data {
    pub fn reboot(_flags: u32, _delay: u32, _p0: u32, _p1: u32) -> i32 {
        crate::host::with(|h| h.rom_reboots += 1);
        0
    }
}

pub mod usb {
    use crate::host::with;
    use embassy_usb_driver as drv;
    use std::future::{poll_fn, Future};
    use std::marker::PhantomData;
    use std::task::Poll;

    pub struct InterruptHandler<T>(PhantomData<T>);
    pub struct Driver<'d, T>(u8, PhantomData<&'d T>);
    impl<'d, T> Driver<'d, T> {
        pub fn new<P, I>(_p: P, _i: I) -> Self { Driver(1, PhantomData) }
    }
    pub struct Ep(drv::EndpointInfo);
    pub struct Bus;
    pub struct Pipe;

    fn ready_if<T>(mut f: impl FnMut() -> Option<T>) -> impl Future<Output = T> {
        poll_fn(move |_| match f() {
            Some(v) => Poll::Ready(v),
            None => Poll::Pending,
        })
    }

    impl<'d, T> Driver<'d, T> {
        fn ep(&mut self, dir: drv::Direction, ty: drv::EndpointType, size: u16, interval: u8) -> Ep {
            let addr = drv::EndpointAddress::from_parts(self.0 as usize, dir);
            self.0 += 1;
            Ep(drv::EndpointInfo { addr, ep_type: ty, max_packet_size: size, interval_ms: interval })
        }
    }
    impl<'d, T: 'd> drv::Driver<'d> for Driver<'d, T> {
        type EndpointOut = Ep;
        type EndpointIn = Ep;
        type ControlPipe = Pipe;
        type Bus = Bus;
        fn alloc_endpoint_out(&mut self, ty: drv::EndpointType, size: u16, interval: u8) -> Result<Ep, drv::EndpointAllocError> {
            Ok(self.ep(drv::Direction::Out, ty, size, interval))
        }
        fn alloc_endpoint_in(&mut self, ty: drv::EndpointType, size: u16, interval: u8) -> Result<Ep, drv::EndpointAllocError> {
            Ok(self.ep(drv::Direction::In, ty, size, interval))
        }
        fn start(self, _max: u16) -> (Bus, Pipe) { (Bus, Pipe) }
    }
    impl drv::Bus for Bus {
        async fn enable(&mut self) {}
        async fn disable(&mut self) {}
        async fn poll(&mut self) -> drv::Event {
            ready_if(|| with(|h| h.bus_events.pop_front())).await
        }
        fn endpoint_set_enabled(&mut self, _a: drv::EndpointAddress, enabled: bool) {
            with(|h| h.enabled = enabled)
        }
        fn endpoint_set_stalled(&mut self, _a: drv::EndpointAddress, _s: bool) {}
        fn endpoint_is_stalled(&mut self, _a: drv::EndpointAddress) -> bool { false }
        async fn remote_wakeup(&mut self) -> Result<(), drv::Unsupported> { Ok(()) }
    }
    impl drv::ControlPipe for Pipe {
        fn max_packet_size(&self) -> usize { 64 }
        async fn setup(&mut self) -> [u8; 8] {
            ready_if(|| with(|h| if h.now_us >= h.setup_ready_us { h.setups.pop_front() } else { None })).await
        }
        async fn data_out(&mut self, _b: &mut [u8], _f: bool, _l: bool) -> Result<usize, drv::EndpointError> { Ok(0) }
        async fn data_in(&mut self, _d: &[u8], _f: bool, _l: bool) -> Result<(), drv::EndpointError> { Ok(()) }
        /// The host's next request follows one frame after this status stage.
        async fn accept(&mut self) { with(|h| h.setup_ready_us = h.now_us + 1000) }
        async fn reject(&mut self) { with(|h| h.setup_ready_us = h.now_us + 1000) }
        async fn accept_set_address(&mut self, _a: u8) {}
    }
    impl drv::Endpoint for Ep {
        fn info(&self) -> &drv::EndpointInfo { &self.0 }
        async fn wait_enabled(&mut self) { ready_if(|| with(|h| h.enabled.then_some(()))).await }
    }
    impl drv::EndpointOut for Ep {
        async fn read(&mut self, buf: &mut [u8]) -> Result<usize, drv::EndpointError> {
            let p = ready_if(|| with(|h| h.out.pop_front())).await;
            buf[..p.len()].copy_from_slice(&p);
            Ok(p.len())
        }
    }
    impl drv::EndpointIn for Ep {
        async fn write(&mut self, data: &[u8]) -> Result<(), drv::EndpointError> {
            ready_if(|| with(|h| {
                if h.in_armed.is_some() { return None; }
                h.in_armed = Some(data.to_vec());
                Some(())
            }))
            .await;
            Ok(())
        }
    }
}
